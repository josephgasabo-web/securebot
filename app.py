"""
SecureBot web interface.
    streamlit run app.py
"""

import streamlit as st

from bot import SecureBot
from config import CHAT_MODEL, EMBED_MODEL

st.set_page_config(page_title="SecureBot", page_icon="🛡️")

EXAMPLES = [
    "How do I know if an email is phishing?",
    "My password showed up in a data breach. What should I do?",
    "Is an authenticator app safer than SMS codes?",
    "Check this message: Kindly be advised your account has been suspended. "
    "Verify your identity immediately at paypal-secure.xyz",
    "How strong is the password Summer2024! ?",
]


@st.cache_resource
def load_bot():
    return SecureBot()


# ── Sidebar ──────────────────────────────────────────────────────────────────
with st.sidebar:
    st.title("🛡️ SecureBot")
    st.write("A cybersecurity assistant that answers from trusted documents "
             "and can scan messages and test passwords.")
    st.subheader("Try asking")
    for example in EXAMPLES:
        if st.button(example, use_container_width=True):
            st.session_state.pending = example
    st.divider()
    if st.button("🗑️ Clear chat", use_container_width=True):
        st.session_state.messages = []
        st.rerun()
    st.caption(f"Chat model: {CHAT_MODEL} · Embeddings: {EMBED_MODEL}")
    st.caption("⚠️ Use example passwords only. Never type a password you actually use "
               "into any chatbot.")

# ── Load the bot ─────────────────────────────────────────────────────────────
try:
    bot = load_bot()
except Exception as e:
    st.error(f"Could not start SecureBot: {e}")
    st.stop()

if bot.collection.count() == 0:
    st.warning("The knowledge base is empty. Run `python ingest.py` in the terminal, "
               "then refresh this page.")

# ── Chat ─────────────────────────────────────────────────────────────────────
st.title("Ask SecureBot")

if "messages" not in st.session_state:
    st.session_state.messages = []

for msg in st.session_state.messages:
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])
        if msg.get("tools"):
            st.caption("🔧 Used: " + ", ".join(msg["tools"]))
        if msg.get("sources"):
            with st.expander("📚 Sources"):
                for s in msg["sources"]:
                    st.write(f"- {s}")

question = st.chat_input("Ask a security question or paste a suspicious message...")
if "pending" in st.session_state:
    question = st.session_state.pop("pending")

if question:
    with st.chat_message("user"):
        st.markdown(question)

    history = [{"role": m["role"], "content": m["content"]}
               for m in st.session_state.messages]

    with st.chat_message("assistant"):
        with st.spinner("Searching the knowledge base..."):
            try:
                result = bot.ask(question, history)
            except Exception as e:
                st.error(f"Ollama error: {e}\n\nIs Ollama running, and did you pull "
                         f"`{CHAT_MODEL}` and `{EMBED_MODEL}`?")
                st.stop()
        st.markdown(result["answer"])
        if result["tools_used"]:
            st.caption("🔧 Used: " + ", ".join(result["tools_used"]))
        if result["sources"]:
            with st.expander("📚 Sources"):
                for s in result["sources"]:
                    st.write(f"- {s}")

    st.session_state.messages += [
        {"role": "user", "content": question},
        {"role": "assistant", "content": result["answer"],
         "sources": result["sources"], "tools": result["tools_used"]},
    ]
