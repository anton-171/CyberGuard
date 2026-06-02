"""
URL configuration for core app
"""
from django.urls import path
from django.contrib import admin
from . import views
from django.contrib.auth import views as auth_views
from django.conf.urls.static import static
from django.conf import settings


urlpatterns = [
    path('', views.index, name='index'),
    path('admin/', admin.site.urls),
    path('chat/<uuid:session_id>/', views.index, name='chat_session'), # NEW: For loading old chats
    path('knowledge-hub/', views.knowledge_hub, name='knowledge_hub'),
    path('quizzes/', views.quizzes, name='quizzes'),
    path('about/', views.about, name='about'),
    path('api/analyze/', views.analyze_risk, name='analyze_risk'),
    path('api/delete-session/<uuid:session_id>/', views.delete_session, name='delete_session'),
    path("login/", views.login, name="login"),
    path("logout/", views.logout, name="logout"),
    path("verify/", views.verify_code, name="verify_code"),
    path('sign-up/', views.signup, name='sign-up'),
    path('forgot-password/', views.request_password_reset, name='request_password_reset'),
    path('reset-password/', views.reset_password_verify, name='reset_password_verify'),
    path('support/', views.support_view, name='support'),
    path('cookie-policy/', views.cookie_policy, name='cookie_policy'),
    path('verify/resend/', views.resend_code, name='resend_code'),
]

#if settings.DEBUG:
   # urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
