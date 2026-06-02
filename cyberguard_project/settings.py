"""
Django settings for CyberGuard project
"""
import os
from pathlib import Path
from dotenv import load_dotenv

# 1. Define BASE_DIR first
BASE_DIR = Path(__file__).resolve().parent.parent

# 2. Use BASE_DIR to find the .env file
load_dotenv(os.path.join(BASE_DIR, '.env'))

# SECURITY WARNING: keep the secret key used in production secret!
SECRET_KEY = 'django-insecure-cyberguard-demo-key-change-in-production'

# Crypto auth guard: use a distinct server key for keyed email fingerprinting
SERVER_SECRET = os.environ.get('SERVER_SECRET', 'very-insecure-dev-server-secret')
SLOW_HASH_ITERATIONS = int(os.environ.get('SLOW_HASH_ITERATIONS', 300000))

# SECURITY WARNING: don't run with debug turned on in production!
DEBUG = True

ALLOWED_HOSTS = ['*']

#MEDIA_URL = "/documents/"
#MEDIA_ROOT = BASE_DIR / "documents"

# Application definition
INSTALLED_APPS = [
    'django.contrib.contenttypes',
    'django.contrib.staticfiles',
    'django.contrib.auth',
    "django.contrib.messages",
    'django.contrib.sessions',
    'django.contrib.admin',
    'anymail',
    'core',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
]

ROOT_URLCONF = 'cyberguard_project.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'core' / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = 'cyberguard_project.wsgi.application'

# Database
DATABASES = {'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'db.sqlite3',
    }
}

#EMAIL_BACKEND = 'django.core.mail.backends.console.EmailBackend'
#DEFAULT_FROM_EMAIL = 'ARead171@hotmail.com'

# Ensure this is the ONLY EMAIL_BACKEND line in the whole file

EMAIL_BACKEND = "anymail.backends.mailgun.EmailBackend"

# This logic is great—it covers all bases!
MY_DOMAIN = os.environ.get("MAILGUN_DOMAIN")

ANYMAIL = {
    "MAILGUN_API_KEY": os.environ.get("MAILGUN_API_KEY"),
    "MAILGUN_SENDER_DOMAIN": MY_DOMAIN,
}

# CRITICAL: Ensure this uses the same domain
DEFAULT_FROM_EMAIL = f"CyberGuard Support <postmaster@{MY_DOMAIN}>"

# Static files (CSS, JavaScript, Images)
STATIC_URL = 'static/'

LOGIN_URL = '/login/'

# Session / cookie configuration
# Keep users logged in for 14 days unless they explicitly log out.
SESSION_COOKIE_AGE = 60 * 60 * 24 * 14  # 14 days in seconds
SESSION_EXPIRE_AT_BROWSER_CLOSE = False

# Default primary key field type
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# Allow large Base64 image strings to be sent to the server
DATA_UPLOAD_MAX_MEMORY_SIZE = 15728640  # 15 MB
