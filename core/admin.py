from django.contrib import admin
from .models import *

admin.site.register(CyberGuardUser)
admin.site.register(ChatSession)
admin.site.register(ChatMessage)

