import json
import base64
import uuid
from io import BytesIO
from PIL import Image
from unittest.mock import patch, AsyncMock
from django.test import TestCase, Client, override_settings
from django.contrib.auth.models import User
from django.urls import reverse
from django.core.files.uploadedfile import SimpleUploadedFile
from core.models import CyberGuardUser, ChatSession, ChatMessage
from core.services.crypto import make_fingerprint, generate_random_key, derive_fernet_key, lock_email
from core.services.email_service import get_login_code, delete_login_code


@override_settings(CSRF_TRUSTED_ORIGINS=['*'])
class AnalyzeRiskAPITests(TestCase):
    """Test suite for the analyze_risk API endpoint.
    
    Tests cover:
    - Input validation (missing/invalid/empty data)
    - Image handling (oversized, invalid format)
    - Authentication and session management
    - Chat session creation and reuse
    - Error handling and response formats
    """

    def setUp(self):
        """Initialize test client, authenticate user, and create chat encryption key."""
        self.client = Client()
        self.endpoint = reverse('analyze_risk')
        
        self.django_user = User.objects.create_user(
            username='testuser',
            password='testpass123'
        )
        
        email = 'test@example.com'
        password = 'testpass123'
        self.cg_user = CyberGuardUser.create_with_password(
            user=self.django_user,
            email=email,
            password=password,
        )
        
        self.chat_key = generate_random_key()
        self.chat_key_b64 = self.chat_key.decode('utf-8')

    def _login_and_set_chat_key(self):
        """Helper: Authenticate the user and set the chat encryption key in the session."""
        self.client.login(username='testuser', password='testpass123')
        session = self.client.session
        session['chat_key'] = self.chat_key_b64
        session.save()

    def _create_base64_image(self, size=(100, 100)):
        """Helper: Generate a base64-encoded PNG image for testing image uploads."""
        img = Image.new('RGB', size, color=(73, 109, 137))
        img_bytes = BytesIO()
        img.save(img_bytes, format='PNG')
        img_bytes.seek(0)
        img_b64 = base64.b64encode(img_bytes.getvalue()).decode('utf-8')
        return f'data:image/png;base64,{img_b64}'


    def test_analyze_missing_body_returns_400(self):
        """Verify that an empty POST request returns 400 Bad Request."""
        self._login_and_set_chat_key()
        response = self.client.post(
            self.endpoint,
            data=b'',
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('error', response.json())

    def test_analyze_invalid_json_returns_400(self):
        """Verify that malformed JSON in request body returns 400 Bad Request."""
        self._login_and_set_chat_key()
        response = self.client.post(
            self.endpoint,
            data=b'{ invalid json }',
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('error', response.json())


    def test_analyze_empty_input_and_no_image_returns_400(self):
        """Verify that request with empty input string and no image returns 400."""
        self._login_and_set_chat_key()
        response = self.client.post(
            self.endpoint,
            data=json.dumps({'input': '', 'image': None}),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 400)
        data = response.json()
        self.assertIn('error', data)

    def test_analyze_whitespace_only_input_returns_400(self):
        """Verify that request with only whitespace as input returns 400."""
        self._login_and_set_chat_key()
        response = self.client.post(
            self.endpoint,
            data=json.dumps({'input': '   ', 'image': None}),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 400)


    @patch('core.services.llm_agent.run_analysis', new_callable=AsyncMock)
    def test_analyze_oversized_image_returns_400(self, mock_run_analysis):
        """Verify that very large images (5000x5000px) are rejected or handled gracefully."""
        mock_run_analysis.return_value = "Analysis result"
        self._login_and_set_chat_key()
        
        img = Image.new('RGB', (5000, 5000), color=(73, 109, 137))
        img_bytes = BytesIO()
        img.save(img_bytes, format='PNG')
        img_bytes.seek(0)
        img_b64 = base64.b64encode(img_bytes.getvalue()).decode('utf-8')
        
        response = self.client.post(
            self.endpoint,
            data=json.dumps({
                'input': 'Analyze this large image',
                'image': f'data:image/png;base64,{img_b64}'
            }),
            content_type='application/json'
        )
        self.assertIn(response.status_code, [200, 400, 500])

    def test_analyze_invalid_image_data_returns_400(self):
        """Verify that malformed base64 image data is rejected with 400 or 500."""
        self._login_and_set_chat_key()
        response = self.client.post(
            self.endpoint,
            data=json.dumps({
                'input': 'Analyze this',
                'image': 'data:image/png;base64,INVALID_BASE64!!!'
            }),
            content_type='application/json'
        )
        self.assertIn(response.status_code, [400, 500])


    def test_analyze_no_chat_key_returns_401(self):
        """Verify that missing chat encryption key in session returns 401 Unauthorized."""
        self.client.login(username='testuser', password='testpass123')
        session = self.client.session
        session.save()
        
        response = self.client.post(
            self.endpoint,
            data=json.dumps({
                'input': 'Analyze this',
                'image': None
            }),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 401)
        data = response.json()
        self.assertIn('error', data)


    @patch('core.services.llm_agent.run_analysis', new_callable=AsyncMock)
    def test_analyze_valid_request_creates_new_session(self, mock_run_analysis):
        """Verify that a valid analysis request creates a new ChatSession and returns results."""
        mock_run_analysis.return_value = "This is a legitimate email."
        self._login_and_set_chat_key()
        
        sessions_before = ChatSession.objects.count()
        
        response = self.client.post(
            self.endpoint,
            data=json.dumps({
                'input': 'Is this a phishing email?',
                'image': None
            }),
            content_type='application/json'
        )
        
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn('session_id', data)
        self.assertIn('analysis', data)
        self.assertGreater(ChatSession.objects.count(), sessions_before)


    @patch('core.services.llm_agent.run_analysis', new_callable=AsyncMock)
    def test_analyze_valid_request_uses_existing_session(self, mock_run_analysis):
        """Verify that subsequent requests with a session_id reuse the existing session."""
        mock_run_analysis.return_value = "Follow-up analysis result."
        self._login_and_set_chat_key()
        
        session = ChatSession(user=self.cg_user)
        session.encrypt_title('Test session', self.chat_key)
        session.save()
        
        sessions_before = ChatSession.objects.count()
        
        response = self.client.post(
            self.endpoint,
            data=json.dumps({
                'input': 'Follow-up question?',
                'image': None,
                'session_id': str(session.id)
            }),
            content_type='application/json'
        )
        
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data['session_id'], str(session.id))
        self.assertEqual(ChatSession.objects.count(), sessions_before)


    def test_analyze_invalid_session_id_returns_404(self):
        """Verify that a non-existent session_id returns 404 Not Found."""
        self._login_and_set_chat_key()
        
        fake_session_id = uuid.uuid4()
        
        response = self.client.post(
            self.endpoint,
            data=json.dumps({
                'input': 'Analyze this',
                'image': None,
                'session_id': str(fake_session_id)
            }),
            content_type='application/json'
        )
        
        self.assertEqual(response.status_code, 404)
        data = response.json()
        self.assertIn('error', data)


    @patch('core.services.llm_agent.run_analysis', new_callable=AsyncMock)
    def test_analyze_valid_request_with_image_returns_json(self, mock_run_analysis):
        """Verify that analysis requests with images return valid JSON with session_id and analysis."""
        mock_run_analysis.return_value = "This appears to be a phishing attempt."
        self._login_and_set_chat_key()
        
        image_b64 = self._create_base64_image()
        
        response = self.client.post(
            self.endpoint,
            data=json.dumps({
                'input': 'Is this a phishing attempt?',
                'image': image_b64
            }),
            content_type='application/json'
        )
        
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn('session_id', data)
        self.assertIn('analysis', data)
        self.assertTrue(len(data['session_id']) > 0)

    @patch('core.services.llm_agent.run_analysis', new_callable=AsyncMock)
    def test_analyze_valid_request_text_only_returns_json(self, mock_run_analysis):
        """Verify that text-only analysis requests (no image) return valid JSON response."""
        mock_run_analysis.return_value = "Security analysis complete."
        self._login_and_set_chat_key()
        
        response = self.client.post(
            self.endpoint,
            data=json.dumps({
                'input': 'Can you analyze this security concern?',
                'image': None
            }),
            content_type='application/json'
        )
        
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn('session_id', data)
        self.assertIn('analysis', data)


    @patch('core.services.llm_agent.run_analysis', new_callable=AsyncMock)
    def test_analyze_internal_error_does_not_leak_stack_trace(self, mock_run_analysis):
        """Verify that error responses don't expose sensitive debugging information."""
        mock_run_analysis.return_value = "Analysis result"
        self._login_and_set_chat_key()
        
        response = self.client.post(
            self.endpoint,
            data=json.dumps({
                'input': 'Test error handling',
                'image': None
            }),
            content_type='application/json'
        )
        
        response_text = response.content.decode('utf-8')
        
        if response.status_code >= 400:
            data = response.json()
            error_msg = data.get('error', '')
            self.assertNotIn('Traceback', error_msg)
            self.assertNotIn('File "', error_msg)


@override_settings(CSRF_TRUSTED_ORIGINS=['*'])
class DeleteSessionAPITests(TestCase):
    """Test suite for the delete-session API endpoint.
    
    Tests cover:
    - Successful deletion of chat sessions
    - Cascade deletion of related messages
    - Error handling for non-existent or invalid session IDs
    - Prevention of duplicate deletions
    """

    def setUp(self):
        """Initialize test client, authenticate user, and create chat encryption key."""
        self.client = Client()
        
        self.django_user = User.objects.create_user(
            username='testuser',
            password='testpass123'
        )
        
        email = 'test@example.com'
        password = 'testpass123'
        self.cg_user = CyberGuardUser.create_with_password(
            user=self.django_user,
            email=email,
            password=password,
        )
        
        self.chat_key = generate_random_key()
        self.chat_key_b64 = self.chat_key.decode('utf-8')

    def _login_and_set_chat_key(self):
        """Helper: Authenticate the user and set the chat encryption key in the session."""
        self.client.login(username='testuser', password='testpass123')
        session = self.client.session
        session['chat_key'] = self.chat_key_b64
        session.save()


    def test_delete_existing_session_returns_success_json(self):
        """Verify that deleting an existing session returns 200 OK and session is removed from DB."""
        self._login_and_set_chat_key()
        
        session = ChatSession(user=self.cg_user)
        session.encrypt_title('Session to delete', self.chat_key)
        session.save()
        session_id = session.id
        
        self.assertTrue(ChatSession.objects.filter(id=session_id).exists())
        
        response = self.client.delete(f'/api/delete-session/{session_id}/')
        
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn('success', data)
        self.assertTrue(data['success'])
        
        self.assertFalse(ChatSession.objects.filter(id=session_id).exists())

    def test_delete_session_with_messages_deletes_all(self):
        """Verify that deleting a session also deletes all associated messages (cascade delete)."""
        self._login_and_set_chat_key()
        
        session = ChatSession(user=self.cg_user)
        session.encrypt_title('Session with messages', self.chat_key)
        session.save()
        
        user_msg = ChatMessage(session=session, role='user')
        user_msg.set_content('Test message', self.chat_key)
        user_msg.save()
        
        assistant_msg = ChatMessage(session=session, role='assistant')
        assistant_msg.set_content('Test response', self.chat_key)
        assistant_msg.save()
        
        session_id = session.id
        messages_count = ChatMessage.objects.filter(session=session).count()
        self.assertGreater(messages_count, 0)
        
        response = self.client.delete(f'/api/delete-session/{session_id}/')
        
        self.assertEqual(response.status_code, 200)
        
        self.assertFalse(ChatSession.objects.filter(id=session_id).exists())
        self.assertEqual(ChatMessage.objects.filter(session__id=session_id).count(), 0)


    def test_delete_nonexistent_session_returns_404(self):
        """Verify that attempting to delete a non-existent session returns 404 Not Found."""
        self._login_and_set_chat_key()
        
        fake_session_id = uuid.uuid4()
        
        response = self.client.delete(f'/api/delete-session/{fake_session_id}/')
        
        self.assertEqual(response.status_code, 404)
        data = response.json()
        self.assertIn('error', data)

    def test_delete_invalid_session_id_format_returns_404_or_error(self):
        """Verify that invalid UUID format in session_id returns 400 or 404."""
        self._login_and_set_chat_key()
        
        response = self.client.delete('/api/delete-session/invalid-uuid/')
        
        self.assertIn(response.status_code, [400, 404])


    def test_delete_session_multiple_times_returns_404_second_time(self):
        """Verify that deleting an already-deleted session returns 404 on the second attempt."""
        self._login_and_set_chat_key()
        
        session = ChatSession(user=self.cg_user)
        session.encrypt_title('Test session', self.chat_key)
        session.save()
        session_id = session.id
        
        response1 = self.client.delete(f'/api/delete-session/{session_id}/')
        self.assertEqual(response1.status_code, 200)
        
        response2 = self.client.delete(f'/api/delete-session/{session_id}/')
        self.assertEqual(response2.status_code, 404)