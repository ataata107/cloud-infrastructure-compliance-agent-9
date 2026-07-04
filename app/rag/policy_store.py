"""FAISS-backed semantic retrieval for compliance policies."""
from __future__ import annotations

import os
from typing import List

from app.models import Policy, ResourceConfig
from app.data.policies import COMPLIANCE_POLICIES


class PolicyStore:
    """Builds an in-memory FAISS index over policy descriptions and supports
    semantic similarity search filtered by resource type.

    Set MOCK_EMBEDDINGS=1 to skip the HuggingFace model download and use
    simple keyword scoring instead — useful for CI and unit tests.
    """

    def __init__(self) -> None:
        self._by_type: dict[str, list[Policy]] = {}
        for policy in COMPLIANCE_POLICIES:
            for rt in policy.resource_types:
                self._by_type.setdefault(rt.value, []).append(policy)

        self._use_embeddings = os.getenv("MOCK_EMBEDDINGS", "0") != "1"
        self._vectorstore = None

        if self._use_embeddings:
            self._build_index()

    # ------------------------------------------------------------------
    # Index construction
    # ------------------------------------------------------------------

    def _build_index(self) -> None:
        from langchain_community.vectorstores import FAISS
        from langchain_community.embeddings import HuggingFaceEmbeddings
        from langchain_core.documents import Document

        embeddings = HuggingFaceEmbeddings(
            model_name="all-MiniLM-L6-v2",
            model_kwargs={"device": "cpu"},
            encode_kwargs={"normalize_embeddings": True},
        )
        docs = [
            Document(
                page_content=f"{p.name}. {p.description}. Keywords: {', '.join(p.tags)}",
                metadata={"policy_id": p.id},
            )
            for p in COMPLIANCE_POLICIES
        ]
        self._vectorstore = FAISS.from_documents(docs, embeddings)

    # ------------------------------------------------------------------
    # Retrieval
    # ------------------------------------------------------------------

    def get_policies_for_resource(
        self,
        resource: ResourceConfig,
        top_k: int = 10,
    ) -> list[Policy]:
        """Return policies applicable to a resource, ranked by semantic relevance."""
        rtype = resource.type.value
        type_policies = self._by_type.get(rtype, [])
        if not type_policies:
            return []

        if self._use_embeddings and self._vectorstore:
            return self._ranked_by_embedding(resource, type_policies, top_k)

        return self._ranked_by_keywords(resource, type_policies, top_k)

    def _ranked_by_embedding(
        self,
        resource: ResourceConfig,
        type_policies: list[Policy],
        top_k: int,
    ) -> list[Policy]:
        query = self._resource_query(resource)
        hits = self._vectorstore.similarity_search(query, k=len(COMPLIANCE_POLICIES))

        type_ids = {p.id for p in type_policies}
        policy_map = {p.id: p for p in type_policies}

        ordered: list[Policy] = []
        seen: set[str] = set()
        for hit in hits:
            pid = hit.metadata["policy_id"]
            if pid in type_ids and pid not in seen:
                ordered.append(policy_map[pid])
                seen.add(pid)
            if len(ordered) >= top_k:
                break

        # Append any type policies not surfaced by similarity search
        for p in type_policies:
            if p.id not in seen:
                ordered.append(p)

        return ordered[:top_k]

    def _ranked_by_keywords(
        self,
        resource: ResourceConfig,
        type_policies: list[Policy],
        top_k: int,
    ) -> list[Policy]:
        query_words = set(self._resource_query(resource).lower().split())
        scored: list[tuple[int, Policy]] = []
        for policy in type_policies:
            text = f"{policy.name} {policy.description} {' '.join(policy.tags)}".lower()
            score = sum(1 for w in query_words if w in text)
            scored.append((score, policy))
        scored.sort(key=lambda x: -x[0])
        return [p for _, p in scored[:top_k]]

    @staticmethod
    def _resource_query(resource: ResourceConfig) -> str:
        parts = [resource.type.value, resource.name]
        parts += list(resource.properties.keys())[:6]
        parts += list(resource.tags.values())[:3]
        return " ".join(str(p) for p in parts if p)
