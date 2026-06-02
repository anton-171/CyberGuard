from django.test import TestCase, override_settings
from django.core import mail
from unittest.mock import patch, Mock, call
from core.services.email_service import send_verification_email


class MailgunEmailServiceTests(TestCase):
    """Test suite for Mailgun API integration in email service.
    
    Tests cover:
    - Successful Mailgun API requests with proper endpoint, auth, and payload
    - Correct verification code generation and email content
    - Fallback to Django email backend when Mailgun credentials are missing
    - Error handling and resilience (network errors don't crash)
    - Multiple sequential email sends
    - Complete end-to-end integration flow
    """

    def test_send_verification_email_with_mailgun_api_success(self):
        """
        Test that send_verification_email successfully calls Mailgun API
        when credentials are configured.
        """
        with patch('core.services.email_service.requests.post') as mock_post:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_post.return_value = mock_response

            with patch.dict('os.environ', {
                'MAILGUN_API_KEY': 'test-api-key',
                'MAILGUN_ENDPOINT': 'https://api.mailgun.net/v3/mg.example.com/messages',
                'MAILGUN_FROM': 'noreply@mg.example.com'
            }):
                send_verification_email('user@example.com', '123456')

            # Verify requests.post was called
            mock_post.assert_called_once()
            self.assertTrue(mock_post.called)

    def test_send_verification_email_mailgun_correct_endpoint(self):
        """
        Test that send_verification_email uses the correct Mailgun endpoint URL.
        """
        with patch('core.services.email_service.requests.post') as mock_post:
            mock_response = Mock()
            mock_post.return_value = mock_response

            endpoint = 'https://api.mailgun.net/v3/mg.example.com/messages'
            with patch.dict('os.environ', {
                'MAILGUN_API_KEY': 'test-api-key',
                'MAILGUN_ENDPOINT': endpoint,
                'MAILGUN_FROM': 'noreply@mg.example.com'
            }):
                send_verification_email('user@example.com', '123456')

            # Verify the endpoint was used
            mock_post.assert_called_once()
            args, kwargs = mock_post.call_args
            self.assertEqual(args[0], endpoint)

    def test_send_verification_email_mailgun_correct_auth(self):
        """
        Test that send_verification_email uses correct authentication
        (API key with 'api' as username).
        """
        with patch('core.services.email_service.requests.post') as mock_post:
            mock_response = Mock()
            mock_post.return_value = mock_response

            api_key = 'test-api-key-12345'
            with patch.dict('os.environ', {
                'MAILGUN_API_KEY': api_key,
                'MAILGUN_ENDPOINT': 'https://api.mailgun.net/v3/mg.example.com/messages',
                'MAILGUN_FROM': 'noreply@mg.example.com'
            }):
                send_verification_email('user@example.com', '123456')

            # Verify auth parameter
            mock_post.assert_called_once()
            args, kwargs = mock_post.call_args
            self.assertEqual(kwargs['auth'], ('api', api_key))

    def test_send_verification_email_mailgun_correct_payload(self):
        """
        Test that send_verification_email sends correct data to Mailgun:
        from, to, subject, and verification code.
        """
        with patch('core.services.email_service.requests.post') as mock_post:
            mock_response = Mock()
            mock_post.return_value = mock_response

            email = 'testuser@example.com'
            code = '654321'
            from_email = 'noreply@mg.example.com'

            with patch.dict('os.environ', {
                'MAILGUN_API_KEY': 'test-api-key',
                'MAILGUN_ENDPOINT': 'https://api.mailgun.net/v3/mg.example.com/messages',
                'MAILGUN_FROM': from_email
            }):
                send_verification_email(email, code)

            # Verify data payload
            mock_post.assert_called_once()
            args, kwargs = mock_post.call_args
            data = kwargs['data']
            self.assertEqual(data['from'], from_email)
            self.assertEqual(data['to'], email)
            self.assertEqual(data['subject'], 'Your Verification Code')
            self.assertIn(code, data['text'])

    def test_send_verification_email_fallback_no_api_key(self):
        """
        Test that send_verification_email falls back to Django backend
        when MAILGUN_API_KEY is not set.
        """
        with patch('core.services.email_service.requests.post') as mock_post:
            with patch.dict('os.environ', {
                'MAILGUN_API_KEY': '',
                'MAILGUN_ENDPOINT': 'https://api.mailgun.net/v3/mg.example.com/messages',
                'MAILGUN_FROM': 'noreply@mg.example.com'
            }, clear=False):
                send_verification_email('user@example.com', '123456')

            # Verify requests.post was NOT called
            mock_post.assert_not_called()

    def test_send_verification_email_fallback_no_endpoint(self):
        """
        Test that send_verification_email falls back to Django backend
        when MAILGUN_ENDPOINT is not set.
        """
        with patch('core.services.email_service.requests.post') as mock_post:
            with patch.dict('os.environ', {
                'MAILGUN_API_KEY': 'test-api-key',
                'MAILGUN_ENDPOINT': '',
                'MAILGUN_FROM': 'noreply@mg.example.com'
            }, clear=False):
                send_verification_email('user@example.com', '123456')

            # Verify requests.post was NOT called
            mock_post.assert_not_called()

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_send_verification_email_fallback_uses_django_backend(self):
        """
        Test that fallback to Django email backend works correctly
        and email is sent via Django's configured backend.
        """
        with patch.dict('os.environ', {
            'MAILGUN_API_KEY': '',
            'MAILGUN_ENDPOINT': ''
        }, clear=False):
            send_verification_email('fallback@example.com', '999999')

            # Verify email was sent via Django backend
            self.assertEqual(len(mail.outbox), 1)
            email = mail.outbox[0]
            self.assertEqual(email.to, ['fallback@example.com'])
            self.assertEqual(email.subject, 'Your Verification Code')
            self.assertIn('999999', email.body)

    def test_send_verification_email_mailgun_request_exception_fallback(self):
        """
        Test that send_verification_email handles request exceptions
        and attempts fallback (doesn't raise exception).
        """
        with patch('core.services.email_service.requests.post') as mock_post:
            mock_post.side_effect = Exception('Network error')

            with patch.dict('os.environ', {
                'MAILGUN_API_KEY': 'test-api-key',
                'MAILGUN_ENDPOINT': 'https://api.mailgun.net/v3/mg.example.com/messages',
                'MAILGUN_FROM': 'noreply@mg.example.com'
            }):
                # Should not raise an exception
                try:
                    send_verification_email('user@example.com', '123456')
                except Exception:
                    self.fail("send_verification_email raised an exception on network error")

    def test_send_verification_email_mailgun_multiple_calls(self):
        """
        Test that send_verification_email can be called multiple times
        with different recipients and codes.
        """
        with patch('core.services.email_service.requests.post') as mock_post:
            mock_response = Mock()
            mock_post.return_value = mock_response

            with patch.dict('os.environ', {
                'MAILGUN_API_KEY': 'test-api-key',
                'MAILGUN_ENDPOINT': 'https://api.mailgun.net/v3/mg.example.com/messages',
                'MAILGUN_FROM': 'noreply@mg.example.com'
            }):
                send_verification_email('user1@example.com', '111111')
                send_verification_email('user2@example.com', '222222')
                send_verification_email('user3@example.com', '333333')

            # Verify all three calls were made
            self.assertEqual(mock_post.call_count, 3)

    def test_send_verification_email_mailgun_complete_flow(self):
        """
        Test complete Mailgun API integration with all parameters
        correctly set and verified.
        """
        with patch('core.services.email_service.requests.post') as mock_post:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_post.return_value = mock_response

            email = 'integration@example.com'
            code = 'TESTCODE123'
            api_key = 'key-abc123def456'
            endpoint = 'https://api.mailgun.net/v3/mg.test.com/messages'
            from_email = 'verify@mg.test.com'

            with patch.dict('os.environ', {
                'MAILGUN_API_KEY': api_key,
                'MAILGUN_ENDPOINT': endpoint,
                'MAILGUN_FROM': from_email
            }):
                send_verification_email(email, code)

            mock_post.assert_called_once()
            args, kwargs = mock_post.call_args
            self.assertEqual(args[0], endpoint)
            self.assertEqual(kwargs['auth'], ('api', api_key))
            self.assertEqual(kwargs['data']['from'], from_email)
            self.assertEqual(kwargs['data']['to'], email)
            self.assertEqual(kwargs['data']['subject'], 'Your Verification Code')
            self.assertEqual(kwargs['data']['text'], f'Your login verification code is: {code}')
