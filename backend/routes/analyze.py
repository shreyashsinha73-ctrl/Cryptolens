import asyncio
import logging
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
import uuid
import aiofiles
from typing import Optional, Dict, Any
from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile, status, BackgroundTasks
from backend.core.security import verify_api_auth
from backend.schemas.analysis import ErrorResponse, UploadResponse
from backend.schemas.sidecar import IPsecSidecarConfig
from backend.scoring.scoring_engine import ScoringEngine
from backend.services.result_store import ResultStore
from backend.services.analyzer_provider import get_analyzer_provider
from backend.scoring.compliance_engine import ComplianceEngine

router = APIRouter()
logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
UPLOAD_DIR = PROJECT_ROOT / "backend" / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_MB", "50")) * 1024 * 1024
MAX_SIDECAR_BYTES = 64 * 1024

# Leading magic bytes of the capture formats we accept (pcap LE/BE, nanosecond pcap, pcapng).
_PCAP_MAGICS = (
    b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)


def _new_job_id(prefix: str = "job") -> str:
    """Unguessable job identifier (96 bits). Job IDs double as read capabilities."""
    return f"{prefix}_{secrets.token_hex(12)}"

from backend.services.analyzer_provider import AnalyzerProvider

# 2. Instantiate the engines globally for the route
scorer = ScoringEngine()
provider = get_analyzer_provider()
compliance_engine = ComplianceEngine()
result_store = ResultStore()

def _build_briefing(findings, control_plane):
    from backend.remediation.remediation_engine import RemediationEngine
    rem = RemediationEngine().generate_remediation(findings=findings, control_plane=control_plane or {})
    return {k: rem.get(k) for k in (
        "executive_summary", "verbose_report", "findings_explanations",
        "engine_used", "cached_badge", "is_ai_generated",
    )}


async def _attach_briefing(job_id: str, payload: dict):
    briefing = None
    try:
        briefing = await asyncio.wait_for(
            asyncio.to_thread(_build_briefing, payload.get("threat_matrix") or [], payload.get("control_plane")),
            timeout=20.0,
        )
    except Exception as exc:
        logger.warning("Executive briefing failed for %s (%s); using rules fallback", job_id, type(exc).__name__)
    if not briefing or not (briefing.get("verbose_report") or briefing.get("executive_summary")):
        from backend.services.hardening_advice import build_input, rules_advice
        text = rules_advice(build_input(payload))["summary"]
        briefing = {"executive_summary": text, "verbose_report": text, "findings_explanations": [],
                    "engine_used": "Rules", "cached_badge": None, "is_ai_generated": False}
    try:
        stored = result_store.load(job_id)
        stored["remediation"] = briefing
        result_store.save(job_id, stored)
    except Exception as exc:
        logger.warning("Could not store briefing for %s: %s", job_id, exc)

def _backup_to_cloudinary(file_path_str: str, filename: str):
    try:
        from backend.services.cloud_storage import upload_capture_file
        p = Path(file_path_str)
        if p.exists():
            with open(p, "rb") as f:
                content = f.read()
            upload_capture_file(content, filename)
    except Exception as exc:
        logger.warning(f"Cloudinary backup skipped: {exc}")


async def process_pcap_pipeline(job_id: str, file_path: Path, sidecar_config: Optional[dict] = None):

    try:
        # Part 2 is integrated through AnalyzerProvider with optional operator sidecar.
        analysis_input = await asyncio.to_thread(provider.get_analysis, str(file_path), sidecar_config=sidecar_config)

        # Observed ESP sequence-number evidence (metadata only) grades replay protection.
        try:
            from backend.routes.xai import _extract_esp_records_from_pcap
            from backend.engine.xai.threat_localizer import detect_replay_attacks
            esp_records = await asyncio.to_thread(_extract_esp_records_from_pcap, file_path, 500)
            if esp_records:
                dp = analysis_input.setdefault("data_plane", {}) or {}
                analysis_input["data_plane"] = dp
                dp["esp_packet_count"] = len(esp_records)
                dp["replay_candidate_count"] = len(detect_replay_attacks(esp_records))
                dp["esp_records"] = [
                    {
                        "timestamp": r.timestamp,
                        "frame_number": r.frame_number,
                        "src_ip": r.src_ip,
                        "dst_ip": r.dst_ip,
                        "packet_length": r.packet_length,
                        "spi": r.spi,
                        "seq_num": r.seq_num,
                    }
                    for r in esp_records[:60]
                ]
        except Exception as exc:
            logger.warning("Replay evidence extraction skipped: %s", type(exc).__name__)


        # Part 5: authoritative security scoring
        evaluation = scorer.evaluate(analysis_input)

        # Part 5: standards alignment
        compliance_result = compliance_engine.evaluate(analysis_input)

        # Calculate processed packet count from the available data plane.
        processed_packets = sum(
            item.get("packet_count", 0)
            for item in analysis_input.get("data_plane", {}).get(
                "detected_traffic", []
            )
        )

        security_score = evaluation["score"]

        if security_score is None:
            risk_level = "NOT_ASSESSED"
        else:
            risk_level = evaluation["risk_level"]

        result_payload = {
            "job_id": job_id,
            "status": "completed",
            "summary": {
                "overall_security_score": security_score,
                "risk_level": risk_level,
                "base_risk_level": evaluation.get("base_risk_level"),
                "risk_review": evaluation.get("risk_review"),
                "score_observed_only": evaluation.get("score_observed_only"),
                "score_if_unobserved_fail": evaluation.get("score_if_unobserved_fail"),
                "score_if_unobserved_pass": evaluation.get("score_if_unobserved_pass"),
                "score_headline": evaluation.get("score_headline"),
                "coverage": evaluation.get("coverage"),
                "coverage_ratio": evaluation.get("coverage_ratio"),
                "confidence_label": evaluation.get("confidence_label"),
                "ai_confidence_score": evaluation["ai_confidence_score"],
                "agreement_flag": evaluation["agreement_flag"],
                "processed_packets": processed_packets,
            },
            "control_plane": analysis_input.get("control_plane"),
            "data_plane": analysis_input.get("data_plane"),
            "score_breakdown": evaluation.get(
                "score_breakdown", {}
            ),
            "threat_matrix": evaluation.get(
                "findings", []
            ),
            "compliance": compliance_result,
            "pcap_file": str(Path(file_path).resolve()),
            "remediation": None,
        }

        # Core analysis persisted FIRST; Gemini steps (if any) must never fail the job.
        result_store.save(job_id, result_payload)

        # AI briefings are decoupled and only requested when operator visits AI Insights.

    except Exception as exc:
        logger.exception("Analysis pipeline failed for %s", job_id)
        error_payload = {
            "job_id": job_id,
            "status": "failed",
            "error": {
                "error_code": "ANALYSIS_FAILED",
                "message": "Analysis failed. Check that the file is a valid IPsec capture.",
            },
        }

        result_store.save(job_id, error_payload)
@router.post(
    "/analyze",
    response_model=UploadResponse,
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        400: {"model": ErrorResponse},
        500: {"model": ErrorResponse},
    },
)
async def analyze_pcap(
    background_tasks: BackgroundTasks,
    request: Request,
    file: UploadFile = File(...),
    sidecar: Optional[UploadFile] = File(default=None),
    sidecar_json: Optional[str] = Form(default=None),
):
    import json
    verify_api_auth(request)
    file_ext = Path(file.filename or "").suffix.lower()
    if file_ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error_code": "INVALID_FILE_FORMAT",
                "message": "Only .pcap, .pcapng, and .cap files are supported.",
            },
        )

    # Parse and validate sidecar configuration if supplied
    sidecar_data = None
    if sidecar and sidecar.filename:
        try:
            content = await sidecar.read(MAX_SIDECAR_BYTES + 1)
            if len(content) > MAX_SIDECAR_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail={"error_code": "SIDECAR_TOO_LARGE", "message": "Sidecar JSON exceeds 64 KB."},
                )
            if content:
                raw_sidecar = json.loads(content.decode("utf-8"))
                sidecar_data = IPsecSidecarConfig(**raw_sidecar).model_dump(exclude_unset=True)
        except HTTPException:
            raise
        except json.JSONDecodeError as jde:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error_code": "INVALID_SIDECAR_JSON",
                    "message": f"Malformed sidecar JSON: {str(jde)}",
                },
            )
        except Exception as ve:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail={
                    "error_code": "INVALID_SIDECAR_SCHEMA",
                    "message": f"Sidecar schema validation failed: {str(ve)}",
                },
            )
    elif sidecar_json:
        if len(sidecar_json) > MAX_SIDECAR_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail={"error_code": "SIDECAR_TOO_LARGE", "message": "Sidecar JSON exceeds 64 KB."},
            )
        try:
            raw_sidecar = json.loads(sidecar_json)
            sidecar_data = IPsecSidecarConfig(**raw_sidecar).model_dump(exclude_unset=True)
        except json.JSONDecodeError as jde:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error_code": "INVALID_SIDECAR_JSON",
                    "message": f"Malformed sidecar JSON string: {str(jde)}",
                },
            )
        except Exception as ve:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail={
                    "error_code": "INVALID_SIDECAR_SCHEMA",
                    "message": f"Sidecar schema validation failed: {str(ve)}",
                },
            )

    job_id = _new_job_id()
    safe_filename = f"{job_id}{file_ext}"
    file_path = (UPLOAD_DIR / safe_filename).resolve()

    written = 0
    rejection: Optional[HTTPException] = None
    try:
        head = await file.read(4)
        if head not in _PCAP_MAGICS:
            rejection = HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"error_code": "INVALID_FILE_FORMAT", "message": "File is not a pcap or pcapng capture."},
            )
        else:
            async with aiofiles.open(file_path, "wb") as buffer:
                await buffer.write(head)
                written = len(head)
                while chunk := await file.read(1024 * 1024):
                    written += len(chunk)
                    if written > MAX_UPLOAD_BYTES:
                        rejection = HTTPException(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail={
                                "error_code": "FILE_TOO_LARGE",
                                "message": f"Capture exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB upload limit.",
                            },
                        )
                        break
                    await buffer.write(chunk)
    except Exception:
        logger.exception("Could not save upload for %s", job_id)
        rejection = HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error_code": "FILE_SAVE_FAILED", "message": "Could not save uploaded file."},
        )
    finally:
        await file.close()

    if rejection is None and (not file_path.is_file() or file_path.stat().st_size == 0):
        rejection = HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error_code": "FILE_SAVE_FAILED", "message": "Uploaded capture was empty."},
        )
    if rejection is not None:
        file_path.unlink(missing_ok=True)
        raise rejection

    # Register immediately so GET /results/{job_id} never 404s for a valid job
    result_store.save(job_id, {"job_id": job_id, "status": "processing"})

    # Trigger background task with sidecar configuration
    background_tasks.add_task(process_pcap_pipeline, job_id, file_path, sidecar_data)
    background_tasks.add_task(_backup_to_cloudinary, str(file_path), safe_filename)

    return UploadResponse(
        job_id=job_id,
        status="processing",
        filename=Path(file.filename or "").name[:255],
        uploaded_at=datetime.now(timezone.utc).isoformat(),
    )


