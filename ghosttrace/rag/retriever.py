import json
import numpy as np
import faiss
from ghosttrace.utils.paths import KB_DIR
from ghosttrace.ml.embeddings import get_embedding

INDEX_PATH = KB_DIR / "faiss.index"
DOCS_META_PATH = KB_DIR / "docs_meta.json"

def retrieve_similar(behavior_text: str, top_k: int = 3):
    if not INDEX_PATH.exists() or not DOCS_META_PATH.exists():
        return [], 0.0
        
    try:
        index = faiss.read_index(str(INDEX_PATH))
        with open(DOCS_META_PATH, "r", encoding="utf-8") as f:
            meta = json.load(f)
            
        q_emb = get_embedding(behavior_text)
        q_emb_np = np.array([q_emb]).astype('float32')
        
        distances, indices = index.search(q_emb_np, min(top_k, len(meta)))
        
        results = []
        max_sim = 0.0
        
        for i, idx in enumerate(indices[0]):
            if idx == -1:
                continue
            doc = meta[idx]
            # Convert L2 distance to similarity score 0-1
            # Rough conversion for L2 on normalized vectors is 1 - (dist / 4)
            sim = max(0.0, 1.0 - (distances[0][i] / 4.0))
            if sim > max_sim:
                max_sim = sim
                
            results.append({
                "title": doc["title"],
                "content": doc["content"],
                "similarity": sim
            })
            
        rag_score = max_sim * 100
        return results, rag_score
        
    except Exception:
        return [], 0.0
