"""RAG pipeline (spec 4.3): load -> chunk -> embed -> vector store -> retrieve.

* **Load**: MITRE ATT&CK in STIX/JSON (``attack-pattern`` objects), plus any
  ``.md`` / ``.txt`` files (playbooks, company policies, past incidents) in the
  knowledge directories.
* **Chunk**: recursive character splitting, ~1000 characters with 150 overlap
  (same behaviour as LangChain's ``RecursiveCharacterTextSplitter``; that class
  is used when LangChain is installed).
* **Embed**: ``sentence-transformers/all-MiniLM-L6-v2`` when the package is
  installed; otherwise a TF-IDF embedder (scikit-learn) so the pipeline runs
  fully offline.
* **Store**: FAISS ``IndexFlatIP`` when ``faiss`` is installed, otherwise an
  exact numpy cosine search (fine for thousands of chunks).
"""
from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import numpy as np

log = logging.getLogger(__name__)
BUILTIN_KB = Path(__file__).parent / "knowledge"


@dataclass
class Doc:
    text: str
    meta: dict = field(default_factory=dict)


@dataclass
class Hit:
    text: str
    meta: dict
    score: float


# ----------------------------------------------------------------------------- loading
def load_stix(path: Path) -> list[Doc]:
    data = json.loads(path.read_text())
    docs = []
    for obj in data.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), {})
        tid = ext.get("external_id")
        if not tid:
            continue
        tactics = [p["phase_name"] for p in obj.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
        text = f"{tid} {obj['name']} (tactics: {', '.join(tactics)}). {obj.get('description', '')}"
        docs.append(Doc(text=text, meta={"kind": "mitre", "technique_id": tid, "name": obj["name"],
                                         "tactic": tactics[0] if tactics else "", "source": path.name}))
    return docs


def load_text(path: Path) -> list[Doc]:
    text = path.read_text()
    # Keep markdown sections together so a chunk carries its heading.
    sections, current = [], []
    for line in text.splitlines():
        if line.startswith("## ") and current:
            sections.append("\n".join(current))
            current = []
        current.append(line)
    if current:
        sections.append("\n".join(current))
    out = []
    for s in sections:
        title = s.splitlines()[0].lstrip("# ").strip() if s.strip() else path.stem
        out.append(Doc(text=s.strip(), meta={"kind": "guide", "title": title, "source": path.name}))
    return out


def load_dir(directory: Path) -> list[Doc]:
    docs: list[Doc] = []
    for p in sorted(directory.glob("*")):
        if p.suffix == ".json" and p.name != "threat_intel.json":
            try:
                docs += load_stix(p)
            except Exception as exc:
                log.warning("skipping %s: %s", p, exc)
        elif p.suffix in (".md", ".txt"):
            docs += load_text(p)
    return docs


# ----------------------------------------------------------------------------- chunking
def recursive_split(text: str, chunk_size: int = 1000, overlap: int = 150,
                    separators: tuple[str, ...] = ("\n\n", "\n", ". ", " ", "")) -> list[str]:
    try:  # use LangChain's splitter when available, as the spec suggests
        from langchain_text_splitters import RecursiveCharacterTextSplitter  # type: ignore

        return RecursiveCharacterTextSplitter(chunk_size=chunk_size, chunk_overlap=overlap).split_text(text)
    except ImportError:
        pass

    def split(t: str, seps: tuple[str, ...]) -> list[str]:
        if len(t) <= chunk_size:
            return [t]
        sep, rest = seps[0], seps[1:]
        parts = list(t) if sep == "" else t.split(sep)
        pieces, buf = [], ""
        for part in parts:
            cand = (buf + sep + part) if buf else part
            if len(cand) <= chunk_size:
                buf = cand
                continue
            if buf:
                pieces.append(buf)
            if len(part) > chunk_size and rest:
                pieces.extend(split(part, rest))
                buf = ""
            else:
                buf = part
        if buf:
            pieces.append(buf)
        return pieces

    pieces = split(text, separators)
    if overlap <= 0 or len(pieces) < 2:
        return pieces
    out = [pieces[0]]
    for p in pieces[1:]:
        tail = out[-1][-overlap:]
        out.append((tail + " " + p) if len(tail + p) < chunk_size + overlap else p)
    return out


def chunk_docs(docs: list[Doc], chunk_size: int = 1000, overlap: int = 150) -> list[Doc]:
    out = []
    for d in docs:
        for i, c in enumerate(recursive_split(d.text, chunk_size, overlap)):
            out.append(Doc(text=c, meta={**d.meta, "chunk": i}))
    return out


# ----------------------------------------------------------------------------- embedding
class TfidfEmbedder:
    name = "tfidf"

    def __init__(self):
        from sklearn.feature_extraction.text import TfidfVectorizer

        self.vec = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, stop_words="english")

    def fit(self, texts: list[str]) -> np.ndarray:
        return self._norm(self.vec.fit_transform(texts).toarray())

    def embed(self, texts: list[str]) -> np.ndarray:
        return self._norm(self.vec.transform(texts).toarray())

    @staticmethod
    def _norm(m: np.ndarray) -> np.ndarray:
        n = np.linalg.norm(m, axis=1, keepdims=True)
        n[n == 0] = 1
        return (m / n).astype("float32")


class MiniLMEmbedder:
    name = "all-MiniLM-L6-v2"

    def __init__(self, model: str = "sentence-transformers/all-MiniLM-L6-v2"):
        from sentence_transformers import SentenceTransformer  # optional dependency

        self.model = SentenceTransformer(model)

    def fit(self, texts: list[str]) -> np.ndarray:
        return self.embed(texts)

    def embed(self, texts: list[str]) -> np.ndarray:
        return np.asarray(self.model.encode(texts, normalize_embeddings=True), dtype="float32")


def default_embedder():
    if os.getenv("WARDEN_EMBEDDER", "auto") != "tfidf":
        try:
            return MiniLMEmbedder()
        except Exception as exc:
            log.info("sentence-transformers unavailable (%s); using TF-IDF embeddings", exc.__class__.__name__)
    return TfidfEmbedder()


# ----------------------------------------------------------------------------- store
class VectorStore:
    def __init__(self, vectors: np.ndarray):
        self.backend = "numpy"
        self.vectors = vectors
        try:
            import faiss  # type: ignore

            self.index = faiss.IndexFlatIP(vectors.shape[1])
            self.index.add(vectors)
            self.backend = "faiss"
        except ImportError:
            self.index = None

    def search(self, q: np.ndarray, k: int) -> list[tuple[int, float]]:
        if self.index is not None:
            scores, idx = self.index.search(q.reshape(1, -1), k)
            return [(int(i), float(s)) for i, s in zip(idx[0], scores[0]) if i >= 0]
        sims = self.vectors @ q.reshape(-1)
        top = np.argsort(-sims)[:k]
        return [(int(i), float(sims[i])) for i in top]


class KnowledgeBase:
    def __init__(self, dirs: Optional[list[Path]] = None, embedder=None, chunk_size: int = 1000, overlap: int = 150):
        dirs = dirs or [BUILTIN_KB] + ([Path(os.environ["WARDEN_KB_DIR"])] if os.getenv("WARDEN_KB_DIR") else [])
        docs: list[Doc] = []
        for d in dirs:
            if d.exists():
                docs += load_dir(d)
        self.chunks = chunk_docs(docs, chunk_size, overlap)
        self.embedder = embedder or default_embedder()
        self.store = VectorStore(self.embedder.fit([c.text for c in self.chunks]))

    def retrieve(self, query: str, k: int = 5, kind: Optional[str] = None) -> list[Hit]:
        q = self.embedder.embed([query])[0]
        hits = []
        for i, s in self.store.search(q, k * 4 if kind else k):
            c = self.chunks[i]
            if kind and c.meta.get("kind") != kind:
                continue
            hits.append(Hit(text=c.text, meta=c.meta, score=s))
            if len(hits) >= k:
                break
        return hits

    def technique(self, technique_id: str) -> Optional[Doc]:
        for c in self.chunks:
            if c.meta.get("technique_id") == technique_id and c.meta.get("chunk") == 0:
                return c
        return None


_KB: Optional[KnowledgeBase] = None


def shared_kb() -> KnowledgeBase:
    global _KB
    if _KB is None:
        _KB = KnowledgeBase()
    return _KB
