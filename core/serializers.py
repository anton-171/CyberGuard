from rest_framework import serializers
from .models import CyberGuardUser, ChatSession, ChatMessage



class CyberGuardUserSerializer(serializers.Serializer):
    class Meta:
        model = CyberGuardUser
        fields = '__all__'


class ChatSessionSerializer(serializers.Serializer):
    class Meta:
        model = ChatSession
        fields = '__all__'


class ChatMessageSerializer(serializers.Serializer):
    class Meta:
        model = ChatMessage
        fields = '__all__'