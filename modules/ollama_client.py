"""
Module 0 — Ollama LLM Client

Interface to the local Ollama instance. Sends prompts, receives responses.
Supports health checks and model listing.
"""

import requests
import time
import logging

from config import OLLAMA_BASE_URL, OLLAMA_MODEL, OLLAMA_TIMEOUT, OLLAMA_SYSTEM_PROMPT

logger = logging.getLogger(__name__)


class OllamaClient:
    """Client for communicating with a local Ollama LLM instance."""

    def __init__(self, base_url=None, model=None, timeout=None):
        self.base_url = (base_url or OLLAMA_BASE_URL).rstrip("/")
        self.model = model or OLLAMA_MODEL
        self.timeout = timeout or OLLAMA_TIMEOUT

    def generate(self, prompt: str, system_prompt: str = None) -> dict:
        """
        Send a prompt to Ollama and return the response.

        Args:
            prompt: The user's prompt text.
            system_prompt: Optional system prompt override. Uses default if not provided.

        Returns:
            dict with keys: response, model, eval_count, eval_duration, total_duration, success
        """
        system = system_prompt or OLLAMA_SYSTEM_PROMPT
        url = f"{self.base_url}/api/generate"

        payload = {
            "model": self.model,
            "prompt": prompt,
            "system": system,
            "stream": False,
        }

        start_time = time.time()

        try:
            resp = requests.post(url, json=payload, timeout=self.timeout)
            resp.raise_for_status()
            data = resp.json()

            elapsed_ms = (time.time() - start_time) * 1000

            return {
                "success": True,
                "response": data.get("response", ""),
                "model": data.get("model", self.model),
                "eval_count": data.get("eval_count", 0),
                "eval_duration": data.get("eval_duration", 0),
                "total_duration": data.get("total_duration", 0),
                "response_time_ms": round(elapsed_ms, 2),
            }

        except requests.exceptions.ConnectionError:
            logger.error("Cannot connect to Ollama at %s", self.base_url)
            return {
                "success": False,
                "error": f"Cannot connect to Ollama at {self.base_url}. Is Ollama running?",
                "response": None,
                "response_time_ms": round((time.time() - start_time) * 1000, 2),
            }
        except requests.exceptions.Timeout:
            logger.error("Ollama request timed out after %ds", self.timeout)
            return {
                "success": False,
                "error": f"Ollama request timed out after {self.timeout}s",
                "response": None,
                "response_time_ms": round((time.time() - start_time) * 1000, 2),
            }
        except requests.exceptions.HTTPError as e:
            logger.error("Ollama HTTP error: %s", str(e))
            return {
                "success": False,
                "error": f"Ollama HTTP error: {str(e)}",
                "response": None,
                "response_time_ms": round((time.time() - start_time) * 1000, 2),
            }
        except Exception as e:
            logger.error("Unexpected error communicating with Ollama: %s", str(e))
            return {
                "success": False,
                "error": f"Unexpected error: {str(e)}",
                "response": None,
                "response_time_ms": round((time.time() - start_time) * 1000, 2),
            }

    def health_check(self) -> bool:
        """Check if Ollama is running and responsive."""
        try:
            resp = requests.get(f"{self.base_url}/api/tags", timeout=5)
            return resp.status_code == 200
        except Exception:
            return False

    def list_models(self) -> list:
        """Return list of available models on the Ollama instance."""
        try:
            resp = requests.get(f"{self.base_url}/api/tags", timeout=5)
            resp.raise_for_status()
            data = resp.json()
            return [m.get("name", "unknown") for m in data.get("models", [])]
        except Exception as e:
            logger.error("Failed to list Ollama models: %s", str(e))
            return []

    def get_status(self) -> dict:
        """Get detailed Ollama status information."""
        is_healthy = self.health_check()
        models = self.list_models() if is_healthy else []

        return {
            "healthy": is_healthy,
            "base_url": self.base_url,
            "configured_model": self.model,
            "available_models": models,
            "model_available": self.model in [m.split(":")[0] for m in models] or self.model in models,
        }
