"""
SecureBot core: Retrieval-Augmented Generation (RAG) + tool calling.

For every question:
  1. Retrieve  - find the most relevant chunks in the knowledge base
  2. Augment   - give those chunks to the model along with the question
  3. Generate  - the model answers, citing its sources, and may call a tool
                 (password check or message scan) when the question needs one

Run in the terminal to test without the web interface:
    python bot.py
"""

import json

import chromadb
import ollama

from config import (CHAT_MODEL, EMBED_MODEL, DB_PATH, COLLECTION_NAME,
                    TOP_K, HISTORY_MESSAGES, MAX_TOOL_ROUNDS)
from tools import TOOLS


SYSTEM_PROMPT = """You are SecureBot, a friendly cybersecurity assistant for everyday people.

How to answer:
- Base your answers on the reference documents provided with each question.
  Cite the documents you used in square brackets, like [phishing.md].
- If the documents don't cover the question, say so, then give brief general
  advice and make clear it is not from the reference documents.
- Keep answers short and practical: plain language, numbered steps when helpful.

Tools:
- check_password: use only when the user gives you a specific password to check.
- check_message: use when the user pastes a message or email and asks if it is safe.
- Explain tool results in plain language. A tool result is evidence, not certainty.

Safety rules:
- Never repeat a password back to the user.
- Remind users not to share their real, in-use passwords with any chatbot,
  including you, when they check one.
- Never ask for passwords, verification codes, or card or account numbers.
- Only help with defending people and systems. Decline requests to attack,
  hack or scam others."""


def clean_answer(text):
    """Removes any model reasoning that ends with </think>."""
    return (text or "").split("</think>")[-1].strip()


class SecureBot:
    def __init__(self, chat_model=CHAT_MODEL, embed_model=EMBED_MODEL, db_path=DB_PATH):
        self.chat_model = chat_model
        self.embed_model = embed_model
        client = chromadb.PersistentClient(path=db_path)
        self.collection = client.get_or_create_collection(
            COLLECTION_NAME, metadata={"hnsw:space": "cosine"})

    # ── 1. Retrieve ──────────────────────────────────────────────────────────
    def retrieve(self, question, k=TOP_K):
        """Returns the k chunks most similar in meaning to the question."""
        count = self.collection.count()
        if count == 0:
            return []
        vector = ollama.embed(model=self.embed_model, input=question).embeddings[0]
        res = self.collection.query(query_embeddings=[vector], n_results=min(k, count))
        return [{"text": doc, "source": meta["source"], "section": meta["section"]}
                for doc, meta in zip(res["documents"][0], res["metadatas"][0])]

    # ── 2 + 3. Augment and generate ─────────────────────────────────────────
    def _chat(self, messages, use_tools=True):
        kwargs = {"model": self.chat_model, "messages": messages}
        if use_tools:
            kwargs["tools"] = list(TOOLS.values())
        if self.chat_model.startswith("qwen3"):
            kwargs["think"] = False   # skip slow step-by-step "thinking" mode
        return ollama.chat(**kwargs)

    def ask(self, question, history=None):
        """
        Answers a question.
        history: earlier messages as [{"role": "user"|"assistant", "content": str}]
        Returns {"answer", "sources", "tools_used"}.
        """
        chunks = self.retrieve(question)
        context = "\n\n".join(f"[{c['source']}]\n{c['text']}" for c in chunks) \
            or "(The knowledge base is empty. Run: python ingest.py)"

        messages = [{"role": "system", "content": SYSTEM_PROMPT}]
        messages += (history or [])[-HISTORY_MESSAGES:]
        messages.append({"role": "user", "content":
                         f"{question}\n\n---\nReference documents:\n\n{context}"})

        tools_used = []
        for _ in range(MAX_TOOL_ROUNDS):
            reply = self._chat(messages).message
            if not reply.tool_calls:
                break
            messages.append(reply)
            for call in reply.tool_calls:
                name = call.function.name
                func = TOOLS.get(name)
                try:
                    result = func(**call.function.arguments) if func else \
                        {"error": f"Unknown tool '{name}'"}
                except Exception as e:  # bad arguments from the model
                    result = {"error": str(e)}
                tools_used.append(name)
                messages.append({"role": "tool", "tool_name": name,
                                 "content": json.dumps(result)})
        else:
            # Tool-call limit reached: ask for a final answer without tools
            reply = self._chat(messages, use_tools=False).message

        sources = list(dict.fromkeys(f"{c['source']} › {c['section']}" for c in chunks))
        return {"answer": clean_answer(reply.content) or "Sorry, I couldn't produce an answer.",
                "sources": sources, "tools_used": tools_used}


def main():
    bot = SecureBot()
    print("🛡️  SecureBot (terminal mode). Type 'quit' to exit.\n")
    history = []
    while True:
        question = input("You: ").strip()
        if question.lower() == "quit":
            break
        if not question:
            continue
        result = bot.ask(question, history)
        print(f"\nSecureBot: {result['answer']}")
        if result["tools_used"]:
            print(f"  🔧 Tools used: {', '.join(result['tools_used'])}")
        if result["sources"]:
            print(f"  📚 Sources: {'; '.join(result['sources'])}")
        print()
        history += [{"role": "user", "content": question},
                    {"role": "assistant", "content": result["answer"]}]


if __name__ == "__main__":
    main()
