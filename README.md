# 🛡️ SecureBot: A Cybersecurity Assistant Chatbot

A chatbot that answers everyday security questions using **Retrieval-Augmented Generation (RAG)**: it searches a library of security guides before answering and cites its sources. It can also **call tools**: it tests passwords and scans suspicious messages using code from my earlier projects, [Password Strength Checker](https://github.com/YOUR_USERNAME/password-strength-checker) and [Spam \& AI-Phishing Detector](https://github.com/YOUR_USERNAME/spam-detector).

Everything runs **locally and for free** with open-source models through [Ollama](https://ollama.com). No API keys, and no data leaves your computer except the anonymized breach check.

## ⚡ Try it in 2 minutes

You need [Python 3.9+](https://python.org) and [Ollama](https://ollama.com/download) installed. Then:

```bash
git clone https://github.com/josephgasabo-web/securebot.git
cd securebot
pip install -r requirements.txt
ollama pull qwen3:4b
ollama pull nomic-embed-text
python ingest.py
streamlit run app.py
```

A chat page opens in your browser. Click an example question in the sidebar, or try:

* *My password showed up in a data breach. What should I do?*
* *Check this message: Kindly be advised your account has been suspended. Verify your identity immediately.*
* *How strong is the password Summer2024! ?*

> The two models are about 3 GB to download the first time. On a Mac, use `python3` and `pip3`.

## 🧠 How It Works

```
Your question
     │
     ▼
1. RETRIEVE  ─ the question is turned into a vector and compared with every
     │          chunk of the knowledge base; the 4 closest chunks are kept
     ▼
2. AUGMENT   ─ those chunks are attached to the question as reference material
     │
     ▼
3. GENERATE  ─ the model answers from the references and cites them
     │
     └── or calls a TOOL when the question needs one:
           check\_password → strength score + Have I Been Pwned breach check
           check\_message  → phishing patterns, trigger words, email header checks
```

**Why RAG?** Language models can confidently make things up. Giving the model trusted documents and asking it to cite them makes answers more accurate and lets the user verify them.

**Why tools?** Some questions need a calculation or a lookup, not an opinion. The model decides when to call a tool, my Python code does the actual work, and the model explains the result in plain language.

## 📁 Project Structure

```
securebot/
├── app.py               ← Streamlit web interface
├── bot.py               ← RAG + tool-calling logic (also runs in the terminal)
├── ingest.py            ← Builds the vector database from the knowledge folder
├── tools.py             ← Tools the model can call
├── config.py            ← Model names and settings
├── password\_checker.py  ← From my Password Strength Checker project
├── spam\_detector.py     ← From my Spam \& AI-Phishing Detector project
├── knowledge/           ← Security guides the bot searches
│   ├── passwords.md
│   ├── phishing.md
│   ├── mfa.md
│   ├── breach\_response.md
│   └── safe\_browsing.md
└── requirements.txt
```

## 🔧 Customize It

* **Add knowledge:** drop a new `.md` file into `knowledge/` (use `#` for the title and `##` for sections), then run `python ingest.py` again.
* **Change the model:** edit `config.py` or set an environment variable, e.g. `SECUREBOT\_CHAT\_MODEL=llama3.2 streamlit run app.py`. The model must support tool calling.
* **Terminal mode:** run `python bot.py` to chat without the web page.

## 🔒 Privacy and Safety

* The models run on your computer. Questions are not sent to any AI company.
* The breach check sends only the first 5 characters of a password's hash to Have I Been Pwned (k-anonymity).
* Tool results never include the password, and the bot is told never to repeat one.
* Even so, **use example passwords only**. Never type a password you actually use into any chatbot.

## ⚠️ Limitations

* Answers are only as complete as the knowledge base, which is small and written for everyday users.
* Small local models can occasionally misread a question or call the wrong tool.
* The message scanner uses pattern detection, so a "LOW" risk result does not guarantee a message is safe.

## 🛠️ Technologies

|Tool|Purpose|
|-|-|
|Ollama (qwen3:4b, nomic-embed-text)|Local language model and embeddings|
|ChromaDB|Vector database for semantic search|
|Streamlit|Web chat interface|
|Python|RAG pipeline, tool calling, security checks|

## 👤 Author

**Joseph Coclet Gasabo**
Cybersecurity \& AI Student, Central Piedmont Community College, Charlotte, NC

