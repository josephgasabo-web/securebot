"""
SecureBot settings. Each value can be overridden with an environment variable,
for example:  SECUREBOT_CHAT_MODEL=llama3.2 streamlit run app.py
"""

import os

# Chat model served by Ollama. It must support tool calling (qwen3 and llama3.2 do).
CHAT_MODEL = os.getenv("SECUREBOT_CHAT_MODEL", "qwen3:4b")

# Embedding model used to turn text into vectors for search.
EMBED_MODEL = os.getenv("SECUREBOT_EMBED_MODEL", "nomic-embed-text")

# Where the knowledge base documents live and where the vector database is saved.
KNOWLEDGE_DIR = os.getenv("SECUREBOT_KNOWLEDGE_DIR", "knowledge")
DB_PATH = os.getenv("SECUREBOT_DB_PATH", "vector_db")
COLLECTION_NAME = "security_docs"

# Retrieval and chat settings
TOP_K = 4                # document chunks retrieved per question
MAX_CHUNK_CHARS = 1200   # longer sections are split into smaller chunks
HISTORY_MESSAGES = 6     # previous messages sent to the model for context
MAX_TOOL_ROUNDS = 3      # safety limit on tool calls per question
