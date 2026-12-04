"""
Step 1 of RAG: build the searchable knowledge base.

Reads every Markdown file in the knowledge folder, splits it into chunks
(one per section, smaller if a section is long), turns each chunk into a
vector with the embedding model, and stores everything in ChromaDB.

Run it once, and again whenever you add or edit documents:
    python ingest.py
"""

import os
import re
import sys

from config import (KNOWLEDGE_DIR, DB_PATH, COLLECTION_NAME,
                    EMBED_MODEL, MAX_CHUNK_CHARS)


def split_into_chunks(text, source, max_chars=MAX_CHUNK_CHARS):
    """
    Splits a Markdown document into chunks, one per '## ' section.
    Each chunk starts with the document title and section name, which
    helps the search match questions to the right place.
    Returns a list of {"text", "source", "section"} dicts.
    """
    title_match = re.search(r"^# (.+)$", text, re.MULTILINE)
    title = title_match.group(1).strip() if title_match else source

    chunks = []
    for part in re.split(r"^## ", text, flags=re.MULTILINE)[1:]:
        heading, _, body = part.partition("\n")
        heading, body = heading.strip(), body.strip()
        if not body:
            continue

        # Keep paragraphs together; start a new piece when one gets too long
        pieces, current = [], ""
        for paragraph in re.split(r"\n\s*\n", body):
            if current and len(current) + len(paragraph) > max_chars:
                pieces.append(current)
                current = paragraph
            else:
                current = f"{current}\n\n{paragraph}" if current else paragraph
        if current:
            pieces.append(current)

        for piece in pieces:
            chunks.append({"text": f"{title} > {heading}\n\n{piece}",
                           "source": source, "section": heading})
    return chunks


def load_documents(folder=KNOWLEDGE_DIR):
    chunks = []
    for name in sorted(os.listdir(folder)):
        if name.endswith(".md"):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                chunks += split_into_chunks(f.read(), source=name)
    return chunks


def main():
    import chromadb
    import ollama

    chunks = load_documents()
    if not chunks:
        print(f"❌ No Markdown documents found in '{KNOWLEDGE_DIR}/'")
        sys.exit(1)
    print(f"📄 Split {len(set(c['source'] for c in chunks))} documents into {len(chunks)} chunks")

    print(f"🔢 Creating embeddings with '{EMBED_MODEL}'...")
    try:
        response = ollama.embed(model=EMBED_MODEL, input=[c["text"] for c in chunks])
    except Exception as e:
        print(f"❌ Could not reach Ollama: {e}")
        print(f"   Is Ollama running? Did you run: ollama pull {EMBED_MODEL}")
        sys.exit(1)

    client = chromadb.PersistentClient(path=DB_PATH)
    try:
        client.delete_collection(COLLECTION_NAME)   # rebuild from scratch
    except Exception:
        pass
    collection = client.create_collection(COLLECTION_NAME,
                                          metadata={"hnsw:space": "cosine"})
    collection.add(
        ids=[f"{c['source']}-{i}" for i, c in enumerate(chunks)],
        documents=[c["text"] for c in chunks],
        embeddings=response.embeddings,
        metadatas=[{"source": c["source"], "section": c["section"]} for c in chunks],
    )
    print(f"✅ Knowledge base saved to '{DB_PATH}/' ({collection.count()} chunks)")


if __name__ == "__main__":
    main()
