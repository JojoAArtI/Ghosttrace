import json
from pathlib import Path
import numpy as np
import faiss
from ghosttrace.utils.paths import KB_DIR
from ghosttrace.ml.embeddings import get_embedding

INDEX_PATH = KB_DIR / "faiss.index"
DOCS_META_PATH = KB_DIR / "docs_meta.json"

def build_kb():
    docs_dir = Path(__file__).parent / "default_threat_docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    
    docs = []
    meta = []
    
    for md_file in docs_dir.glob("*.md"):
        title = md_file.stem.replace("_", " ").title()
        content = md_file.read_text(encoding="utf-8")
        docs.append((title, content))
        
    if not docs:
        return 0
        
    embeddings = []
    for i, (t, c) in enumerate(docs):
        emb = get_embedding(c)
        embeddings.append(emb)
        meta.append({"id": i, "title": t, "content": c, "file": f"{docs_dir.name}/{t}.md"})
        
    embeddings_np = np.array(embeddings).astype('float32')
    
    dimension = embeddings_np.shape[1]
    index = faiss.IndexFlatL2(dimension)
    index.add(embeddings_np)
    
    faiss.write_index(index, str(INDEX_PATH))
    
    with open(DOCS_META_PATH, "w", encoding="utf-8") as f:
        json.dump(meta, f)
        
    return len(docs)
