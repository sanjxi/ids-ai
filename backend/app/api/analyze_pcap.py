from pathlib import Path
from tempfile import NamedTemporaryFile

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.network.pcap_analyzer import PCAPAnalyzer
from app.schemas.pcap import PcapAnalysisResponse


router = APIRouter()


@router.post("/analyze-pcap", response_model=PcapAnalysisResponse)
def analyze_pcap_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    filename = (file.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    ext = Path(filename).suffix.lower()
    if ext not in settings.ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=400, detail="Select a .pcap or .pcapng file.")
    if file.size is not None and file.size > settings.MAX_UPLOAD_SIZE:
        raise HTTPException(status_code=413, detail="Capture exceeds the upload size limit.")

    path = None
    try:
        with NamedTemporaryFile(dir=settings.UPLOAD_DIR, suffix=ext, delete=False) as target:
            path = Path(target.name)
            size = 0
            while chunk := file.file.read(1024 * 1024):
                size += len(chunk)
                if size > settings.MAX_UPLOAD_SIZE:
                    raise HTTPException(status_code=413, detail="Capture exceeds the upload size limit.")
                target.write(chunk)
        return PCAPAnalyzer.process_file(db, path, filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        if path is not None:
            path.unlink(missing_ok=True)
