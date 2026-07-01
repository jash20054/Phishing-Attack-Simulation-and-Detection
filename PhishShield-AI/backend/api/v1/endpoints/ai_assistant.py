"""
PhishShield AI – AI Security Assistant Endpoints
RAG-powered chatbot for phishing intelligence Q&A.
"""
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from backend.models.user import User
from backend.api.v1.dependencies import get_current_user
from backend.services.ai_assistant import AIAssistantService

router = APIRouter()
_assistant = AIAssistantService()


class ChatMessage(BaseModel):
    role: str  # "user" or "assistant"
    content: str


class ChatRequest(BaseModel):
    message: str
    history: Optional[List[ChatMessage]] = None
    context_type: Optional[str] = None  # "email", "url", "attachment", "general"
    context_id: Optional[str] = None    # UUID of a previous scan for context


class ChatResponse(BaseModel):
    reply: str
    sources: List[str]
    confidence: float
    follow_up_questions: List[str]


@router.post("/chat", response_model=ChatResponse, summary="Chat with AI security assistant")
async def chat(
    body: ChatRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Interact with the RAG-powered AI security assistant.
    Ask questions about phishing tactics, IOCs, security best practices, or
    provide context from a previous scan for detailed analysis.
    """
    if len(body.message) > 4000:
        raise HTTPException(400, "Message too long (max 4000 characters)")

    response = await _assistant.chat(
        message=body.message,
        history=body.history or [],
        context_type=body.context_type,
        context_id=body.context_id,
        user_id=str(current_user.id),
    )
    return ChatResponse(**response)


@router.get("/suggestions", summary="Get security awareness tips")
async def get_suggestions(
    topic: Optional[str] = None,
    current_user: User = Depends(get_current_user),
):
    """Returns curated security awareness tips, optionally filtered by topic."""
    tips = await _assistant.get_security_tips(topic=topic)
    return {"topic": topic, "tips": tips}


@router.post("/analyze-text", summary="Analyze arbitrary text for phishing indicators")
async def analyze_text(
    text: str,
    current_user: User = Depends(get_current_user),
):
    """Quick text analysis – identifies social engineering patterns, urgency cues, etc."""
    if len(text) > 10000:
        raise HTTPException(400, "Text too long (max 10,000 characters)")
    return await _assistant.analyze_text(text)
