import json
import re
import uuid
from django.http import JsonResponse
from django.conf import settings
from django.views.decorators.csrf import csrf_exempt
from django.contrib.auth.decorators import login_required
from django.views.decorators.http import require_http_methods
from django.shortcuts import redirect, render
from core.services.llm_agent import run_analysis
from django.contrib.auth.models import User
from core.models import ChatSession, ChatMessage, CyberGuardUser
from django.contrib.auth import login as auth_login, logout as auth_logout
from django.contrib import messages
from core.services.crypto import make_fingerprint, derive_fernet_key, encrypt_text, decrypt_text, lock_email, slow_hash
from asgiref.sync import sync_to_async
import random
from cryptography.fernet import InvalidToken
import os
import base64
import time
from django.core.cache import cache

from core.services import (
    store_login_code,
    get_login_code,
    delete_login_code,
    send_verification_email,
)

from core.services.email_service import send_mailgun_reset_email

# ==========================================
# DEVELOPER BYPASS MODULE
# ==========================================
#ENABLE_DEVELOPER_MODE = True # development — anyone can use the app
ENABLE_DEVELOPER_MODE = False  # production — login required

def developer_or_login_required(view_func):
    def wrapper(request, *args, **kwargs):
        if not request.user.is_authenticated and not ENABLE_DEVELOPER_MODE:
            return redirect('login')
        return view_func(request, *args, **kwargs)
    return wrapper

def get_active_user(request):
    """Returns the logged-in user, OR the developer user if Developer Mode is on."""
    if ENABLE_DEVELOPER_MODE and not request.user.is_authenticated:
        developer_email = "developer@example.com"
        developer_user, _ = User.objects.get_or_create(username="developer_user")
        developer_user.email = developer_email
        developer_user.set_unusable_password()
        developer_user.save()

        cg_user, _ = CyberGuardUser.objects.get_or_create(user=developer_user)

        return cg_user

    if request.user.is_authenticated:
        try:
            return request.user.cyberguarduser
        except CyberGuardUser.DoesNotExist:
            return None

    return None

# Async version of the exact same function for your AI chat view!
aget_active_user = sync_to_async(get_active_user)


@developer_or_login_required
def index(request, session_id=None):
    """Render the main chat interface and load history"""
    cg_user = get_active_user(request)
    if not cg_user:
        return redirect('sign-up')

    chat_key_b64 = request.session.get('chat_key')
    chat_key = chat_key_b64.encode('utf-8') if chat_key_b64 else None

    sessions = ChatSession.objects.filter(user=cg_user).order_by('-created_at')
    for session in sessions:
        if chat_key:
            session.display_title = session.decrypt_title(chat_key)
        else:
            session.display_title = "New Chat"

    chat_messages = []
    current_session_id = None

    if session_id:
        try:
            session = ChatSession.objects.get(id=session_id, user=cg_user)
            current_session_id = str(session.id)
            message_objs = session.messages.all().order_by('created_at')
            for msg in message_objs:
                content = msg.get_content(chat_key) if chat_key else msg.content
                chat_messages.append({
                    'role': msg.role,
                    'content': content,
                })
        except ChatSession.DoesNotExist:
            pass

    masked_email = cg_user.get_masked_email(chat_key) if chat_key else '***'

    return render(request, 'index.html', {
        'sessions': sessions,
        'chat_messages': chat_messages,
        'current_session_id': current_session_id,
        'masked_email': masked_email,
    })

def signup(request):
    if request.method == "POST":
        email = request.POST.get("email").strip().lower()
        password = request.POST.get("password")
        confirm_password = request.POST.get('confirm_password')
        cookie_consent = request.POST.get('cookie_consent')
        if not cookie_consent:
            messages.error(request, "You must agree to the Cookie Policy to create an account.")
            return render(request, 'signup.html')
        if password != confirm_password:
            messages.error(request, "Passwords do not match.")
            return render(request, 'signup.html')

        fingerprint = CyberGuardUser.objects.filter(fingerprint__iexact=make_fingerprint(email)).exists()
        if fingerprint:
            messages.error(request, "Email already registered")
        else:
            # generate verification code for new account
            code = str(random.randint(100000, 999999))

            # store pending signup info in the session
            request.session["pending_signup_email"] = email
            request.session["pending_signup_password"] = password

            # store code in cache for 15 minutes
            store_login_code(email, code, ttl_seconds=900)

            # send verification email
            send_verification_email(email, code)

            messages.info(
                request,
                "We have sent a verification code to your email. "
                "Please enter it to complete sign up.",
            )
            return redirect("verify_code")
    return render(request, "signup.html")

# Login view
def login(request):
    if request.method == "POST":
        email = request.POST.get("email").strip().lower()
        password = request.POST.get("password")
        cg_user = CyberGuardUser.authenticate(email, password)
        if cg_user:
            # --- CLEAR STALE SIGNUP DATA ---
            request.session.pop("pending_signup_email", None)
            request.session.pop("pending_signup_password", None)
            # Remember password (in session memory) so we can derive chat_key after OTP
            request.session["pending_login_password"] = password

            # generate verification code
            code = str(random.randint(100000, 999999))

            # store user id in session for later login
            request.session["cg_user_id"] = str(cg_user.id)
            request.session["pending_login_email"] = email

            # store code in Redis for 15 minutes
            store_login_code(email, code, ttl_seconds=900)

            # send verification email (Mailgun if configured, else Django backend)
            send_verification_email(email, code)
            return redirect("verify_code")
        else:
            messages.error(request, "Invalid email or password")
    return render(request, "login.html")

# Verification view
def verify_code(request):
    email = request.session.get("pending_login_email") or request.session.get("pending_signup_email")
    if not email:
        return redirect("login")

    # Check for brute-force lockout
    fail_key = f"failed_attempts:{email}"
    # Just read the cache. Default to 0 if it doesn't exist.
    attempts = cache.get(fail_key, 0)

    if attempts >= 5:
        delete_login_code(email) # Burn the code
        # Wipe the sensitive session data
        request.session.pop("pending_signup_email", None)
        request.session.pop("pending_signup_password", None)
        request.session.pop("pending_login_email", None)
        request.session.pop("pending_login_password", None)
        request.session.pop("reset_email", None)
        messages.error(request, "Too many attempts. Request a new code.")
        return redirect("login")

    if request.method == "POST":
        input_code = request.POST.get("code")
        stored_code = get_login_code(email) # Helper
        cg_user_id = request.session.get("cg_user_id")
        login_email = request.session.get("pending_login_email")
        signup_email = request.session.get("pending_signup_email")
        signup_password = request.session.get("pending_signup_password")

        # Handle signup verification first if present
        if signup_email and signup_password:
            stored_code = get_login_code(signup_email)
            if input_code == stored_code:
                cache.delete(fail_key) # Success! Clear the strike count
                # avoid duplicate accounts if user was created in parallel
                if CyberGuardUser.objects.filter(fingerprint=make_fingerprint(signup_email)).exists():
                    messages.error(
                        request,
                        "This email is already registered. Please login.",
                    )
                    request.session.pop("pending_signup_email", None)
                    request.session.pop("pending_signup_password", None)
                    delete_login_code(signup_email)
                    return redirect("login")

                # Create an unrelated Django user account (no plain email/password stored in plain form)
                user = User.objects.create_user(username=str(uuid.uuid4()))
                user.set_unusable_password()
                user.save()

                CyberGuardUser.create_with_password(
                    user=user,
                    email=signup_email,
                    password=signup_password
                )

                # clear session and cached code
                request.session.pop("pending_signup_email", None)
                request.session.pop("pending_signup_password", None)
                delete_login_code(signup_email)

                auth_login(request, user)

                signup_cg_user = CyberGuardUser.objects.get(user=user)
                chat_key = derive_fernet_key(signup_password, signup_cg_user.seed)
                request.session["chat_key"] = chat_key.decode("utf-8")

                messages.success(request, "Account created and verified.")
                return redirect("index")
            else:
                # Increment strike count in cache
                attempts += 1
                cache.set(fail_key, attempts, timeout=900)
                messages.error(request, f"Invalid code. {5 - attempts} attempts left.")

        # Otherwise handle login verification
        elif login_email and request.session.get("cg_user_id"):
            stored_code = get_login_code(login_email)
            if input_code == stored_code:
                cache.delete(fail_key)
                try:
                    cg_user = CyberGuardUser.objects.get(id=request.session.get("cg_user_id"))
                except CyberGuardUser.DoesNotExist:
                    messages.error(request, "Unable to complete login at this time")
                    return render(request, "verify_code.html")

                login_password = request.session.get("pending_login_password")
                if not login_password:
                    messages.error(request, "Could not load login key. Please log in again.")
                    return redirect("login")

                auth_login(request, cg_user.user)
                chat_key = derive_fernet_key(login_password, cg_user.seed)
                request.session["chat_key"] = chat_key.decode("utf-8")

                # clear session and cached code
                request.session.pop("cg_user_id", None)
                request.session.pop("pending_login_email", None)
                request.session.pop("pending_login_password", None)
                delete_login_code(login_email)
                return redirect("index")
            else:
                attempts += 1
                cache.set(fail_key, attempts, timeout=900)
                messages.error(request, f"Invalid code. {5 - attempts} attempts left.")

        else:
            messages.error(
                request,
                "No pending verification found. Please log in or sign up again.",
            )

    return render(request, "verify_code.html")

def resend_code(request):
    """
    Handles AJAX requests to resend the verification code.
    Uses cache-based rate limiting tied to the email address.
    """
    # 1. Ensure this is a POST request for security
    if request.method != "POST":
        return JsonResponse({'status': 'error', 'message': 'Invalid method'}, status=405)

    # 2. Identify the user from the session
    email = request.session.get("pending_login_email") or request.session.get("pending_signup_email")
    if not email:
        return JsonResponse({'status': 'error', 'message': 'Session expired. Please log in again.'}, status=400)

    # 3. Check the Rate Limit Lock (Email-based)
    lock_key = f"resend_lock:{email}"
    if not cache.add(lock_key, True, timeout=60):
        # We don't tell them exactly how long is left to prevent info leakage,
        # but "Wait 60s" is standard UX.
        return JsonResponse({'status': 'error', 'message': 'Please wait 60s before resending.'}, status=429)

    try:
        # 4. Generate a new 6-digit code
        code = str(random.randint(100000, 999999))

        # 5. Store the code and send the email
        store_login_code(email, code, ttl_seconds=900)
        send_verification_email(email, code)

        # 6. Set the Rate Limit Lock (60 seconds)
        cache.set(lock_key, True, timeout=60)

        # 7. IMPORTANT: Reset the failed attempts counter
        # This ensures if they were at 4/5 failures, the new code gives them 5 fresh tries.
        cache.delete(f"failed_attempts:{email}")

        return JsonResponse({'status': 'success'})

    except Exception as e:
        # Log the error here if needed
        return JsonResponse({'status': 'error', 'message': 'Failed to send email. Try again later.'}, status=500)


# Logout view
def logout(request):
    request.session.pop("chat_key", None)
    auth_logout(request)
    return redirect("login")

def knowledge_hub(request):
    """Render the educational Knowledge Hub page"""
    return render(request, 'knowledge_hub.html')

def quizzes(request):
    """Render the gamified Quizzes page"""
    return render(request, 'quizzes.html')

def support_view(request):
    return render(request, 'support.html')

def about(request):
    """Render the About Us page"""
    return render(request, 'about.html')

def cookie_policy(request):
    """Render the Cookie Policy page"""
    return render(request, 'cookie_policy.html')


@csrf_exempt
@require_http_methods(["POST"])
def analyze_risk(request):
    try:
        data = json.loads(request.body)
        user_input = data.get('input', '').strip()
        image_data = data.get('image')
        session_id = data.get('session_id')

        if not user_input and not image_data:
            return JsonResponse({'error': 'No input or image provided'}, status=400)

        chat_key_b64 = request.session.get('chat_key')
        if not chat_key_b64 and not ENABLE_DEVELOPER_MODE:
             return JsonResponse({'error': 'Encryption key not found. Please login again.'}, status=401)
        chat_key = chat_key_b64.encode('utf-8') if chat_key_b64 else None

        # 1. GET OR CREATE THE CHAT SESSION (Tab)
        if session_id:
            cg_user = get_active_user(request)
            session = ChatSession.objects.get(id=session_id)
        else:
            cg_user = get_active_user(request)

            if not cg_user:
                return JsonResponse({'error': 'Unauthorized. Please log in.'}, status=401)

            session = ChatSession(user=cg_user)
            session.encrypt_title(user_input[:30] + "..." if user_input else "Image Analysis", chat_key)
            session.save()

        # 2. LOAD HISTORY FROM DATABASE
        db_messages = ChatMessage.objects.filter(session=session).order_by('created_at')
        history = []
        for msg in db_messages:
            content = msg.get_content(chat_key)
            clean_content = re.sub(r'<img src="data:image[^>]+>', '[Image Uploaded]', content)
            history.append({"role": msg.role, "content": clean_content})

        # 3. FORMAT AND SAVE USER MESSAGE
        message_to_save = user_input
        if image_data:
            message_to_save = f'<img src="{image_data}" style="max-width: 100%; max-height: 300px; border-radius: 10px; margin-bottom: 10px; box-shadow: 0 4px 10px rgba(0,0,0,0.1);" alt="Uploaded Image" />\n\n{user_input}'

        user_msg = ChatMessage(
            session=session,
            role="user",
        )
        user_msg.set_content(message_to_save.strip() if message_to_save.strip() else "[Screenshot Uploaded]", chat_key)

        # Encrypt and store the file using unique per-file key
        if image_data:
            import base64
            import binascii
            from io import BytesIO
            # Create a file-like object from the base64 image data
            try:
                image_bytes = base64.b64decode(re.sub(r'^data:image/.+;base64,', '', image_data)) # Strip the data URL prefix if present within handling
            except (binascii.Error, ValueError):
                return JsonResponse({"error": "Invalid image data"}, status=400)
            image_file = BytesIO(image_bytes)
            image_file.name = "uploaded_image.png"
            user_msg.set_document(image_file, chat_key)

        user_msg.save()

        # 4. RUN THE AI AGENT (Pass the DB history!)
        import asyncio
        result = asyncio.run(run_analysis(user_input=user_input, history=history, image_b64=image_data))

        # 5. SAVE THE AI'S RESPONSE
        assistant_msg = ChatMessage(
            session=session,
            role="assistant",
        )
        assistant_msg.set_content(result, chat_key)
        assistant_msg.save()

        # Return the AI response AND the session ID so the frontend remembers which tab it's in
        return JsonResponse({
            'analysis': result,
            'session_id': str(session.id)
        })
    except ChatSession.DoesNotExist:
        return JsonResponse({'error': 'Chat session not found'}, status=404)
    except json.JSONDecodeError:
        return JsonResponse({'error': 'Invalid JSON'}, status=400)
    except Exception as e:
        import traceback
        traceback.print_exc()
        return JsonResponse({'error': f'Server error: {str(e)}'}, status=500)


@csrf_exempt
@require_http_methods(["POST", "DELETE"])
def delete_session(request, session_id):
    try:
        cg_user = get_active_user(request)
        if not cg_user:
            return JsonResponse({'error': 'Unauthorized'}, status=401)

        session = ChatSession.objects.get(id=session_id, user=cg_user)
        session.delete()
        return JsonResponse({'success': True})
    except ChatSession.DoesNotExist:
        return JsonResponse({'error': 'Session not found'}, status=404)


def request_password_reset(request):
    """View to request a password reset code."""
    if request.method == "POST":
        email = request.POST.get("email").strip().lower()

        if not email:
            messages.error(request, "Please enter a valid email.")
            return render(request, "registration/request_reset.html")

        # 1. RATE LIMITING (Anti-Spam Check)
        lock_key = f"resend_lock:{email}"
        if not cache.add(lock_key, True, timeout=60):
            messages.error(request, "Please wait 60 seconds before requesting another reset.")
            return redirect("request_password_reset")

        # 2. ANTI-ENUMERATION: Always set the session variable
        # Even if the user doesn't exist, we let them proceed to the next page
        # so attackers can't guess valid emails based on redirect behavior.
        request.session["reset_email"] = email

        # Check if user exists using your fingerprint method
        fingerprint = make_fingerprint(email)
        cg_user = CyberGuardUser.objects.filter(fingerprint__iexact=fingerprint).first()

        if cg_user:
            # Generate and store verification code
            code = str(random.randint(100000, 999999))
            store_login_code(email, code, ttl_seconds=900)

            # Send verification email via Mailgun
            send_verification_email(email, code)

        # 3. SET RATE LIMIT LOCK & RESET BRUTE FORCE STRIKES
        cache.set(lock_key, True, timeout=60)
        cache.delete(f"failed_attempts:{email}")

        # Show this success message whether the user exists or not
        messages.info(request, "If an account exists, a reset code has been sent to your email.")
        return redirect("reset_password_verify")

    return render(request, "registration/request_reset.html")

def reset_password_verify(request):
    """View to verify the code and set the new password."""
    email = request.session.get("reset_email")

    if not email:
        messages.error(request, "Session expired. Please request a new reset code.")
        return redirect("request_password_reset")

    # 1. BRUTE FORCE LOCKOUT CHECK
    fail_key = f"failed_attempts:{email}"
    attempts = cache.get(fail_key, 0)

    if attempts >= 5:
        delete_login_code(email) # Burn the code
        # Wipe the sensitive session data
        request.session.pop("pending_signup_email", None)
        request.session.pop("pending_signup_password", None)
        request.session.pop("pending_login_email", None)
        request.session.pop("pending_login_password", None)
        request.session.pop("reset_email", None)
        messages.error(request, "Too many attempts. Request a new reset code.")
        return redirect("request_password_reset")

    if request.method == "POST":
        input_code = request.POST.get("code")
        new_password = request.POST.get("new_password")
        confirm_password = request.POST.get("confirm_password")

        if new_password != confirm_password:
            messages.error(request, "Passwords do not match.")
            return render(request, "registration/reset_verify.html")

        stored_code = get_login_code(email)

        if input_code == stored_code:
            cache.delete(fail_key) # Success! Clear the strike count
            # Find the user
            fingerprint = make_fingerprint(email)
            cg_user = CyberGuardUser.objects.filter(fingerprint__iexact=fingerprint).first()

            if cg_user:
                # 1. WIPE OLD DATA TO PREVENT DECRYPTION CRASHES
                ChatSession.objects.filter(user=cg_user).delete()

                # 2. UPDATE SECURITY FIELDS
                # Generate a fresh seed
                new_seed = base64.urlsafe_b64encode(os.urandom(16)).decode('utf-8')
                cg_user.seed = new_seed

                # Update the scrambled password hash
                cg_user.scrambled_password = slow_hash(new_password, salt=new_seed)

                # Derive the new key and re-encrypt the email
                new_key = derive_fernet_key(new_password, new_seed)
                cg_user.locked_email = lock_email(email, new_key)

                cg_user.save()

                # 3. Clean up session and cache
                request.session.pop("reset_email", None)
                delete_login_code(email)

                messages.success(request, "Password reset successfully. Your old chat history has been cleared for security. Please log in.")
                return redirect("login")
            else:
                messages.error(request, "User not found.")
        else:
            try:
                attempts = cache.incr(fail_key)
            except ValueError:
                cache.set(fail_key, 1, timeout=900)
                attempts = 1
            messages.error(request, f"Invalid code. {5 - attempts} attempts left.")

    return render(request, "registration/reset_verify.html")
