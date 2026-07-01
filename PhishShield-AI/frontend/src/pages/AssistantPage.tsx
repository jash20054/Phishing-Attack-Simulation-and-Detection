/**
 * PhishShield AI – AI Security Assistant Page
 * RAG-powered chatbot for phishing intelligence Q&A.
 */
import { useState, useRef, useEffect } from 'react'
import { MessageSquare, Send, Shield, User, Bot, Lightbulb } from 'lucide-react'
import { assistantAPI } from '../lib/api'
import toast from 'react-hot-toast'
import clsx from 'clsx'

interface Message {
  role: 'user' | 'assistant'
  content: string
  sources?: string[]
  followUp?: string[]
}

const STARTER_QUESTIONS = [
  'Why is this email considered phishing?',
  'What are the signs of a BEC attack?',
  'How does DMARC protect against email spoofing?',
  'What is typosquatting and how do I detect it?',
  'Explain homograph attacks',
  'What should I do if I clicked a suspicious link?',
]

export default function AssistantPage() {
  const [messages, setMessages] = useState<Message[]>([
    {
      role: 'assistant',
      content: 'Hello! I\'m PhishShield AI, your security assistant. Ask me about phishing tactics, email security, URL risks, or any cybersecurity question.',
      followUp: STARTER_QUESTIONS.slice(0, 3),
    },
  ])
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)
  const bottomRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [messages])

  const sendMessage = async (text?: string) => {
    const msg = text || input.trim()
    if (!msg || loading) return
    setInput('')

    const userMsg: Message = { role: 'user', content: msg }
    setMessages((prev) => [...prev, userMsg])
    setLoading(true)

    try {
      const history = messages.slice(-10).map((m) => ({ role: m.role, content: m.content }))
      const { data } = await assistantAPI.chat({ message: msg, history })
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: data.reply,
          sources: data.sources,
          followUp: data.follow_up_questions,
        },
      ])
    } catch {
      toast.error('Assistant unavailable. Check your connection.')
      setMessages((prev) => prev.slice(0, -1))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="flex flex-col h-[calc(100vh-8rem)] max-w-3xl">
      <div className="flex items-center gap-3 mb-4">
        <div className="p-2 bg-indigo-600/20 rounded-lg"><MessageSquare className="h-5 w-5 text-indigo-400" /></div>
        <div>
          <h1 className="text-xl font-bold text-white">AI Security Assistant</h1>
          <p className="text-sm text-gray-500">RAG-powered phishing intelligence Q&A</p>
        </div>
      </div>

      {/* Chat messages */}
      <div className="flex-1 overflow-y-auto space-y-4 mb-4 pr-1">
        {messages.map((msg, i) => (
          <div key={i} className={clsx('flex gap-3', msg.role === 'user' ? 'flex-row-reverse' : 'flex-row')}>
            <div className={clsx(
              'h-7 w-7 rounded-full flex items-center justify-center flex-shrink-0 mt-1',
              msg.role === 'user' ? 'bg-blue-600/30' : 'bg-indigo-600/30'
            )}>
              {msg.role === 'user'
                ? <User className="h-3.5 w-3.5 text-blue-400" />
                : <Bot className="h-3.5 w-3.5 text-indigo-400" />
              }
            </div>
            <div className="max-w-[80%]">
              <div className={clsx(
                'rounded-xl px-4 py-3 text-sm',
                msg.role === 'user'
                  ? 'bg-blue-600/20 text-gray-100 border border-blue-800/30'
                  : 'bg-gray-800 text-gray-200 border border-gray-700'
              )}>
                {msg.content}
              </div>
              {msg.sources && msg.sources.length > 0 && (
                <div className="mt-1.5 flex items-center gap-1.5 flex-wrap">
                  <span className="text-xs text-gray-600">Sources:</span>
                  {msg.sources.map((s) => (
                    <span key={s} className="text-xs bg-gray-800 text-gray-500 px-2 py-0.5 rounded border border-gray-700">{s}</span>
                  ))}
                </div>
              )}
              {msg.followUp && msg.followUp.length > 0 && (
                <div className="mt-2 space-y-1">
                  <p className="text-xs text-gray-600 flex items-center gap-1">
                    <Lightbulb className="h-3 w-3" /> Follow-up questions:
                  </p>
                  {msg.followUp.map((q) => (
                    <button
                      key={q}
                      onClick={() => sendMessage(q)}
                      className="block text-xs text-indigo-400 hover:text-indigo-300 text-left transition-colors"
                    >
                      → {q}
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
        ))}
        {loading && (
          <div className="flex gap-3">
            <div className="h-7 w-7 rounded-full bg-indigo-600/30 flex items-center justify-center flex-shrink-0 mt-1">
              <Bot className="h-3.5 w-3.5 text-indigo-400" />
            </div>
            <div className="bg-gray-800 border border-gray-700 rounded-xl px-4 py-3">
              <div className="flex gap-1">
                {[0, 1, 2].map((d) => (
                  <div
                    key={d}
                    className="h-2 w-2 rounded-full bg-gray-500 animate-bounce"
                    style={{ animationDelay: `${d * 0.1}s` }}
                  />
                ))}
              </div>
            </div>
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {/* Input */}
      <div className="flex gap-3">
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && !e.shiftKey && sendMessage()}
          disabled={loading}
          className="input flex-1"
          placeholder="Ask about phishing, BEC, DMARC, URL risks..."
        />
        <button
          onClick={() => sendMessage()}
          disabled={loading || !input.trim()}
          className="btn-primary px-3"
        >
          <Send className="h-4 w-4" />
        </button>
      </div>
    </div>
  )
}
