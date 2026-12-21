"""BGE-M3 embedding service.

The rest of the application only sees ``embed_text`` / ``embed_texts``; how
BGE-M3 is loaded stays here so the model can later back a Qdrant collection
without any caller changing.

    security text -> EmbeddingService -> BGE-M3 -> list[float]

The model is loaded lazily on first use and reused for every later call.
"""

from __future__ import annotations

import logging
import ssl
import threading

import truststore

# ---------------------------------------------------------------------------
# Hugging Face TLS configuration (Windows native certificate store)
# ---------------------------------------------------------------------------
# MUST run before ``sentence_transformers`` is imported — that import
# triggers huggingface_hub initialization which creates the shared HTTP
# client.  If the factory is not replaced first, the default certifi-backed
# client is used and certificate verification fails on this machine.
#
# Integration point: huggingface_hub.set_client_factory /
# set_async_client_factory (public API, hub 2.x).  The factories reproduce
# the hub defaults (event hooks, follow_redirects, timeout) and add
# ``verify=truststore.SSLContext(...)`` so every Hub HTTPS request is
# validated against the Windows native certificate store.
# Certificate verification remains fully ENABLED — verify=False is never
# used anywhere in this file.


def _configure_hf_tls() -> None:
    """Route Hugging Face Hub HTTPS through the Windows native cert store.

    Tries httpx2 (hub 2.x internal HTTP library) first, falls back to
    plain httpx (hub 1.x) so the same code works in either venv.
    """
    try:
        try:
            import httpx2 as _httpx_lib
        except ImportError:
            import httpx as _httpx_lib  # type: ignore[no-redef]

        from huggingface_hub import set_async_client_factory, set_client_factory
        from huggingface_hub.utils._http import (
            async_hf_request_event_hook,
            async_hf_response_event_hook,
            hf_request_event_hook,
        )

        _ssl_ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

        def _truststore_client_factory():
            return _httpx_lib.Client(
                event_hooks={"request": [hf_request_event_hook]},
                follow_redirects=True,
                timeout=None,
                verify=_ssl_ctx,
            )

        def _truststore_async_client_factory():
            return _httpx_lib.AsyncClient(
                event_hooks={
                    "request": [async_hf_request_event_hook],
                    "response": [async_hf_response_event_hook],
                },
                follow_redirects=True,
                timeout=None,
                verify=_ssl_ctx,
            )

        set_client_factory(_truststore_client_factory)
        set_async_client_factory(_truststore_async_client_factory)
        logging.getLogger(__name__).info(
            "Hugging Face HTTP transport configured to validate TLS "
            "against the Windows native certificate store (truststore); "
            "certificate verification remains enabled."
        )
    except Exception as exc:  # noqa: BLE001
        # Never block startup — fall back to hub defaults and surface the
        # reason so the operator can diagnose if downloads still fail.
        logging.getLogger(__name__).warning(
            "Could not configure truststore-backed TLS for Hugging Face "
            "downloads (falling back to hub defaults): %s",
            exc,
        )


_configure_hf_tls()

# sentence_transformers imported AFTER TLS is configured so the hub's
# shared HTTP client is already using the truststore-backed factory by the
# time any network call could be made.
from sentence_transformers import SentenceTransformer  # noqa: E402

from embeddings.config import (  # noqa: E402
    EMBEDDING_BATCH_SIZE,
    EMBEDDING_DEVICE,
    EMBEDDING_MAX_LENGTH,
    EMBEDDING_MODEL,
    EMBEDDING_NORMALIZE,
)

logger = logging.getLogger(__name__)


def resolve_device(device: str = EMBEDDING_DEVICE) -> str:
    """Turn the configured device into a concrete torch device string."""

    if device != "auto":
        return device

    import torch

    return "cuda" if torch.cuda.is_available() else "cpu"


class EmbeddingService:
    """Loads BGE-M3 once and turns security text into dense vectors."""

    def __init__(
        self,
        model_name: str = EMBEDDING_MODEL,
        device: str = EMBEDDING_DEVICE,
        batch_size: int = EMBEDDING_BATCH_SIZE,
        max_length: int = EMBEDDING_MAX_LENGTH,
        normalize: bool = EMBEDDING_NORMALIZE,
    ) -> None:
        self.model_name = model_name
        self.device = resolve_device(device)
        self.batch_size = batch_size
        self.max_length = max_length
        self.normalize = normalize

        self._model: SentenceTransformer | None = None
        self._load_lock = threading.Lock()

    # ------------------------------------------------------------------
    # Model lifecycle
    # ------------------------------------------------------------------

    @property
    def is_loaded(self) -> bool:
        return self._model is not None

    @property
    def model(self) -> SentenceTransformer:
        """The loaded model, loading it on first access."""

        if self._model is None:
            with self._load_lock:
                if self._model is None:
                    self._model = self._load()
        return self._model

    def _load(self) -> SentenceTransformer:
        logger.info(
            "Loading embedding model %s on %s", self.model_name, self.device
        )
        try:
            model = SentenceTransformer(self.model_name, device=self.device)
        except Exception as exc:
            raise EmbeddingError(
                f"Could not load embedding model {self.model_name}: {exc}"
            ) from exc

        model.max_seq_length = self.max_length
        logger.info(
            "Embedding model ready | dimension=%d | max_seq_length=%d",
            model.get_sentence_embedding_dimension(),
            model.max_seq_length,
        )
        return model

    @property
    def dimension(self) -> int:
        """Vector length produced by the model (1024 for BGE-M3)."""

        return self.model.get_sentence_embedding_dimension()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def embed_text(self, text: str) -> list[float]:
        """Embed a single security text."""

        return self.embed_texts([text])[0]

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        """Embed several security texts in batches.

        Raises
        ------
        EmbeddingError
            If any text is not a non-empty string, or inference fails.
        """

        if not texts:
            return []

        for index, text in enumerate(texts):
            if not isinstance(text, str) or not text.strip():
                raise EmbeddingError(
                    f"Text at index {index} must be a non-empty string"
                )

        try:
            vectors = self.model.encode(
                texts,
                batch_size=self.batch_size,
                normalize_embeddings=self.normalize,
                convert_to_numpy=True,
                show_progress_bar=False,
            )
        except Exception as exc:
            raise EmbeddingError(f"Embedding failed: {exc}") from exc

        return [vector.tolist() for vector in vectors]


class EmbeddingError(RuntimeError):
    """Raised when the model cannot be loaded or a text cannot be embedded."""


_service: EmbeddingService | None = None
_service_lock = threading.Lock()


def get_embedding_service() -> EmbeddingService:
    """Process-wide service so BGE-M3 is loaded at most once."""

    global _service

    if _service is None:
        with _service_lock:
            if _service is None:
                _service = EmbeddingService()
    return _service


def embed_text(text: str) -> list[float]:
    """Module-level shortcut around the shared service."""

    return get_embedding_service().embed_text(text)


def embed_texts(texts: list[str]) -> list[list[float]]:
    """Module-level shortcut around the shared service."""

    return get_embedding_service().embed_texts(texts)
