"""
deser_scanner.py — Insecure deserialization detection (OWASP A08:2021).

Phase 12 (docs/AGENTIC_DESIGN.md §M.4). Detection only — benign probe-only, no
gadget chain (§M.4). Every probe is malformed or names a made-up class, so it
can only produce an error when the server actually deserializes the body:

* **Java** — stream magic ``AC ED 00 05`` plus a class descriptor for the
  made-up ``awptf.probe.NoSuchClass`` and a truncated stream;
* **Python pickle** — ``pickle.dumps((1, 2, 3))`` (the echoed tuple proves
  unpickling), a GLOBAL for a made-up module (``awptf_probe``) and a truncated
  protocol-4 stream;
* **PHP serialize / YAML / JSON type hints** — an empty ``stdClass``, a
  ``!!python/name`` tag and ``@class`` / ``@type`` descriptors for a made-up
  class: the engine's parse error is the marker.

A finding needs a frozen engine marker that is absent from the harmless
baseline and is not part of the payload; a generic 500 never matches.
"""
from __future__ import annotations

import pickle
from typing import Any, Dict, List, Optional, Tuple

import requests

from .scanner_base import ScannerBase

#: Java serialization stream magic.
JAVA_MAGIC = b"\xac\xed\x00\x05"

#: Frozen engine markers (§M.4) — an engine-specific error or proof string.
DESER_MARKERS: Dict[str, Tuple[str, ...]] = {
    "java": (
        "java.io.InvalidClassException", "java.io.StreamCorruptedException",
        "java.io.ObjectStreamException", "ObjectInputStream", "ClassNotFoundException",
        "org.apache.commons.collections", "org.springframework.core.SerializableTypeWrapper",
        "com.opensymphony.xwork2", "org.apache.shiro.subject.SimplePrincipalCollection",
    ),
    "pickle": (
        "_pickle.UnpicklingError", "pickle.UnpicklingError", "UnpicklingError",
        "pickle data was truncated", "invalid load key",
        "No module named 'awptf_probe'", "Can't get attribute 'NoSuchClass'",
        "(1, 2, 3)",
    ),
    "php": (
        "unserialize(): Error at offset", "Notice: unserialize", "Warning: unserialize",
        "unserialize()", "PHP Fatal error", "Cannot use object of type stdClass",
    ),
    "yaml": (
        "yaml.constructor.ConstructorError", "ConstructorError",
        "yaml.scanner.ScannerError", "ScannerError",
        "could not determine a constructor", "yaml.parser.ParserError",
    ),
    "json": (
        "InvalidTypeIdException", "Could not resolve type id",
        "com.fasterxml.jackson.databind", "autoType is not support",
        "fastjson.JSONException", "com.alibaba.fastjson.JSONException",
    ),
}

#: Engine → finding severity (JSON type-hint errors are an indicator, not RCE).
ENGINE_SEVERITY: Dict[str, str] = {
    "java": "HIGH", "pickle": "HIGH", "php": "HIGH", "yaml": "HIGH", "json": "MEDIUM",
}

#: Payload list used when no payload file is passed (main.py passes data/deser.txt):
#: text payload lines are sent as extra ``application/octet-stream`` bodies.
DEFAULT_PAYLOADS: Tuple[str, ...] = (
    'O:8:"stdClass":0:{}',
    'O:8:"stdClass":2:{',
    "!!python/name:builtins.str",
    "a: [1, 2",
    '{"@class": "awptf.probe.NoSuchClass"}',
    '{"@type": "awptf.probe.NoSuchClass"}',
)

#: Claim prefix the deterministic evidence lines carry.
CLAIM_PREFIX = "deser:"

#: Bounds: extra text payloads per URL and total probes per URL.
MAX_PAYLOADS = 30
MAX_PROBES = 40


def java_probe_bytes(class_name: str = "awptf.probe.NoSuchClass") -> bytes:
    """A Java stream naming a made-up class (benign, no gadget).

    ``AC ED 00 05`` + ``TC_OBJECT`` + a ``TC_CLASSDESC`` for *class_name* with
    zero fields: a Java deserializer fails with ``ClassNotFoundException`` —
    proof it deserialised the body.
    """
    name = class_name.encode("utf-8")
    return (JAVA_MAGIC + b"\x73\x72" + len(name).to_bytes(2, "big") + name
            + (0).to_bytes(8, "big") + b"\x02" + b"\x00\x00" + b"\x78\x70")


def pickle_probe_bytes(module: str = "awptf_probe", name: str = "NoSuchClass") -> bytes:
    """A pickle GLOBAL for a made-up module (benign: the module does not exist)."""
    return (b"\x80\x04c" + module.encode("ascii") + b"\n" + name.encode("ascii")
            + b"\n)R.")


#: Built-in binary/structured probes: ``(engine, content_type, body_bytes)``.
PROBES: Tuple[Tuple[str, str, bytes], ...] = (
    ("java", "application/x-java-serialized-object", java_probe_bytes()),
    ("java", "application/x-java-serialized-object", JAVA_MAGIC + b"\x00\x01"),
    ("pickle", "application/octet-stream", pickle.dumps((1, 2, 3))),
    ("pickle", "application/octet-stream", pickle_probe_bytes()),
    ("pickle", "application/octet-stream", b"\x80\x04\x00\x00"),
    ("php", "application/octet-stream", b'O:8:"stdClass":0:{}'),
    ("php", "application/octet-stream", b'O:8:"stdClass":2:{'),
    ("yaml", "application/x-yaml", b"!!python/name:builtins.str"),
    ("yaml", "application/x-yaml", b"a: [1, 2"),
    ("json", "application/json", b'{"@class": "awptf.probe.NoSuchClass"}'),
    ("json", "application/json", b'{"@type": "awptf.probe.NoSuchClass"}'),
)


def match_deser_marker(body: str, payload: Optional[Any] = None,
                       baseline: Optional[str] = None) -> Optional[Tuple[str, str]]:
    """The first frozen deserialization ``(engine, marker)`` in *body*, or ``None``.

    The marker must be absent from the harmless *baseline* body and must not be
    part of the *payload* (payload bytes decoded as text), so a reflected probe
    or a generic 500 never matches.
    """
    if not body:
        return None
    payload_text = (payload.decode("utf-8", errors="ignore") if isinstance(payload, bytes)
                    else str(payload or ""))
    for engine, markers in DESER_MARKERS.items():
        for marker in markers:
            if marker not in body:
                continue
            if baseline is not None and marker in baseline:
                continue
            if marker in payload_text:
                continue
            return engine, marker
    return None


class DeserScanner(ScannerBase):
    """OWASP A08:2021 — insecure deserialization (benign error-signature probes)."""

    name = "deser"
    owasp_id = "A08:2021"
    description = ("Insecure deserialization probes — benign malformed / made-up-class "
                   "bodies for Java, Python pickle, PHP serialize, YAML and JSON type hints")
    MAX_PAYLOADS = MAX_PAYLOADS
    MAX_PROBES = MAX_PROBES

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._emitted: set = set()

    def scan(self) -> List[dict]:
        """Probe the target URL itself (agentic entry point)."""
        self.scan_urls([self.target])
        return self.findings

    def scan_urls(self, urls: List[str]) -> List[dict]:
        """POST the probes to each URL; one finding per (url, engine)."""
        for url in dict.fromkeys(str(u) for u in (urls or []) if u):
            self._probe(url)
        return self.findings

    # ── internals ────────────────────────────────────────────────────────────

    def _probes(self) -> List[Tuple[str, bytes]]:
        """Built-in probes plus the text payload lines (file/``-w`` list or defaults)."""
        probes: List[Tuple[str, bytes]] = [(ct, body) for _e, ct, body in PROBES]
        pool = list(self.custom_payloads) if self.custom_payloads else list(DEFAULT_PAYLOADS)
        for line in pool:
            if isinstance(line, str) and line.strip():
                probes.append(("application/octet-stream", line.encode("utf-8")))
        return probes[: self.MAX_PROBES]

    def _probe(self, url: str) -> None:
        """Send the harmless baseline, then every probe, applying the §M.4 guards."""
        try:
            base = self.session.post(url, data=b"awptf-noop",
                                     headers={"Content-Type": "text/plain"},
                                     timeout=self.timeout)
        except requests.RequestException:
            baseline: Optional[str] = None
        else:
            baseline = (base.text or "") if base is not None else None
        self._pause()
        for content_type, body in self._probes():
            try:
                resp = self.session.post(
                    url, data=body,
                    headers={"Content-Type": content_type, "Accept": "*/*"},
                    timeout=self.timeout)
            except requests.RequestException:
                continue
            self._pause()
            if resp is None:
                continue
            text = resp.text or ""
            if baseline is not None and text == baseline:
                continue                      # identical to the harmless baseline
            matched = match_deser_marker(text, body, baseline)
            if matched is None:
                continue
            engine, marker = matched
            if (url, engine) in self._emitted:
                continue
            self._emitted.add((url, engine))
            sent = body.decode("utf-8", errors="replace")[:200]
            self.findings.append(self.attach_response_context(
                self._finding_for(engine, marker, url=url, payload=sent), resp, sent))

    def _finding_for(self, engine: str, marker: str, *, url: str, payload: str) -> dict:
        finding = self._finding(
            title=f"Insecure Deserialization ({engine}) at {url}",
            severity=ENGINE_SEVERITY.get(engine, "HIGH"),
            description=(
                f"The {engine} probe (a malformed or made-up-class serialized object) "
                f"produced the engine error signature {marker!r}. The endpoint attempts "
                "to deserialize untrusted request bodies, which can lead to remote code "
                "execution."),
            evidence=f"deser: {url} engine {engine} marker {marker}",
            recommendation=(
                "Do not deserialize untrusted input. Use a data-only format (JSON with "
                "an explicit schema), signed messages or a strict allow-list."),
            owasp_id=self.owasp_id, url=url, cwe_id="CWE-502",
            parameter="request body", payload=payload,
        )
        finding["type"] = "Insecure Deserialization"
        finding["module"] = self.name
        finding["deser_engine"] = engine
        return finding
