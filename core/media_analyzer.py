"""
InstaRecon - media metadata (EXIF) forensics (deep analysis).

Downloads the public profile picture and the most recent public post
images, then attempts to read their EXIF metadata (camera make/model,
software, timestamps, GPS) using Pillow + piexif.

Instagram normally strips EXIF when re-processing uploads - the module
therefore explicitly reports when metadata appears stripped instead of
pretending nothing was found.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from typing import Optional

import piexif
import requests
from PIL import Image, ExifTags

from config import MEDIA_WORKDIR_NAME, USER_AGENT

log = logging.getLogger("instarecon.media")

# Pillow ExifTags mapping (base IFD tags we care about).
_TAG_NAMES = {v: k for k, v in ExifTags.TAGS.items()}
_MAKE = _TAG_NAMES.get("Make", 271)
_MODEL = _TAG_NAMES.get("Model", 272)
_SOFTWARE = _TAG_NAMES.get("Software", 305)
_DATETIME = _TAG_NAMES.get("DateTime", 306)
_DATETIME_ORIGINAL = _TAG_NAMES.get("DateTimeOriginal", 36867)


@dataclass
class ExifRecord:
    """EXIF inspection result for a single downloaded image."""

    source: str                 # e.g. "profile_picture", "post_1"
    image_url: str = ""
    file_path: str = ""
    stripped: bool = True
    camera_make: str = ""
    camera_model: str = ""
    software: str = ""
    datetime_taken: str = ""
    gps_latitude: Optional[float] = None
    gps_longitude: Optional[float] = None
    raw_tags: dict[str, str] = field(default_factory=dict)
    error: str = ""

    @property
    def gps(self) -> str:
        if self.gps_latitude is None or self.gps_longitude is None:
            return ""
        return f"{self.gps_latitude:.6f}, {self.gps_longitude:.6f}"

    @property
    def has_location(self) -> bool:
        return bool(self.gps)

    def as_dict(self) -> dict:
        return {
            "source": self.source,
            "image_url": self.image_url,
            "file_path": self.file_path,
            "stripped": self.stripped,
            "camera_make": self.camera_make,
            "camera_model": self.camera_model,
            "software": self.software,
            "datetime_taken": self.datetime_taken,
            "gps_latitude": self.gps_latitude,
            "gps_longitude": self.gps_longitude,
            "gps": self.gps,
            "raw_tags": self.raw_tags,
            "error": self.error,
        }


class MediaForensics:
    """Download public images and attempt EXIF extraction."""

    def __init__(self, report_dir: Path, max_images: int = 5) -> None:
        self.report_dir = Path(report_dir)
        self.media_dir = self.report_dir / MEDIA_WORKDIR_NAME
        self.max_images = max_images

    # ------------------------------------------------------------------
    def collect(
        self,
        profile_pic_url: str,
        post_images: list[tuple[str, str]],
        progress_cb=None,
    ) -> list[ExifRecord]:
        """Download profile pic + up to ``max_images`` post images.

        ``post_images`` is a list of ``(post_url, image_url)`` pairs.
        ``progress_cb`` - optional callable invoked after each image.
        """
        records: list[ExifRecord] = []

        # 1. Profile picture --------------------------------------------
        if profile_pic_url:
            record = self._process(
                source="profile_picture",
                post_url="",
                image_url=profile_pic_url,
                filename="profile_picture.jpg",
            )
            if record:
                records.append(record)
            if progress_cb:
                progress_cb()

        # 2. Recent post images ------------------------------------------
        for index, (post_url, image_url) in enumerate(
            post_images[: self.max_images], start=1
        ):
            record = self._process(
                source=f"post_{index}",
                post_url=post_url,
                image_url=image_url,
                filename=f"post_{index}.jpg",
            )
            if record:
                records.append(record)
            if progress_cb:
                progress_cb()

        stripped = sum(1 for r in records if r.stripped)
        log.info(
            "EXIF scan done: %d image(s), %d stripped.",
            len(records),
            stripped,
        )
        return records

    # ------------------------------------------------------------------
    def _process(
        self,
        source: str,
        post_url: str,
        image_url: str,
        filename: str,
    ) -> Optional[ExifRecord]:
        data = self._download(image_url)
        if not data:
            return ExifRecord(
                source=source,
                image_url=image_url,
                stripped=True,
                error="download failed",
            )

        self.media_dir.mkdir(parents=True, exist_ok=True)
        file_path = self.media_dir / filename
        try:
            file_path.write_bytes(data)
        except OSError as exc:
            log.warning("Could not save %s: %s", filename, exc)

        return self._extract(source, image_url, str(file_path), data)

    @staticmethod
    def _download(url: str) -> Optional[bytes]:
        """Fetch a public Instagram CDN image."""
        if not url:
            return None
        try:
            resp = requests.get(
                url,
                headers={"User-Agent": USER_AGENT},
                timeout=20,
            )
            resp.raise_for_status()
            if not resp.content:
                return None
            return resp.content
        except requests.RequestException as exc:
            log.warning("Media download failed: %s", exc)
            return None

    # ------------------------------------------------------------------
    @classmethod
    def _extract(
        cls, source: str, image_url: str, file_path: str, data: bytes
    ) -> ExifRecord:
        """Parse EXIF from image bytes with Pillow, augment with piexif."""
        record = ExifRecord(
            source=source, image_url=image_url, file_path=file_path
        )
        try:
            with Image.open(BytesIO(data)) as img:
                exif = img.getexif()
                exif_bytes = img.info.get("exif")

                if not exif and not exif_bytes:
                    record.stripped = True
                    log.info("%s: no EXIF found (stripped).", source)
                    return record

                # -- Pillow path: base IFD tags ---------------------------
                if exif:
                    make = exif.get(_MAKE)
                    model = exif.get(_MODEL)
                    software = exif.get(_SOFTWARE)
                    dt = exif.get(_DATETIME_ORIGINAL) or exif.get(_DATETIME)
                    record.camera_make = cls._as_text(make)
                    record.camera_model = cls._as_text(model)
                    record.software = cls._as_text(software)
                    record.datetime_taken = cls._as_text(dt)
                    for tag_id, value in exif.items():
                        name = ExifTags.TAGS.get(tag_id, str(tag_id))
                        text = cls._as_text(value)
                        if text:
                            record.raw_tags[name] = text

                # -- piexif path: GPS + full tag dump ---------------------
                if exif_bytes:
                    cls._augment_with_piexif(record, exif_bytes)

                has_data = any(
                    [
                        record.camera_make,
                        record.camera_model,
                        record.software,
                        record.datetime_taken,
                        record.gps_latitude is not None,
                        record.raw_tags,
                    ]
                )
                record.stripped = not has_data
                return record

        except Exception as exc:  # PIL.UnidentifiedImageError etc.
            record.error = str(exc)
            record.stripped = True
            log.warning("EXIF parse error on %s: %s", source, exc)
            return record

    @classmethod
    def _augment_with_piexif(
        cls, record: ExifRecord, exif_bytes: bytes
    ) -> None:
        """Use piexif for GPS and 0th/Exif IFD values Pillow may skip."""
        try:
            exif_dict = piexif.load(exif_bytes)
        except Exception as exc:
            log.debug("piexif could not parse EXIF: %s", exc)
            return

        zeroth = exif_dict.get("0th", {})
        exif_ifd = exif_dict.get("Exif", {})

        record.camera_make = record.camera_make or cls._as_text(
            zeroth.get(piexif.ImageIFD.Make)
        )
        record.camera_model = record.camera_model or cls._as_text(
            zeroth.get(piexif.ImageIFD.Model)
        )
        record.software = record.software or cls._as_text(
            zeroth.get(piexif.ImageIFD.Software)
        )
        record.datetime_taken = record.datetime_taken or cls._as_text(
            exif_ifd.get(piexif.ExifIFD.DateTimeOriginal)
            or zeroth.get(piexif.ImageIFD.DateTime)
        )

        # Raw tag dump (first 25 tags to keep reports readable).
        for ifd in ("0th", "Exif", "GPS", "1st"):
            for tag, value in (exif_dict.get(ifd) or {}).items():
                if len(record.raw_tags) >= 25:
                    break
                name = piexif.TAGS.get(ifd, {}).get(tag, {}).get(
                    "name", f"{ifd}:{tag}"
                )
                text = cls._as_text(value)
                if text:
                    record.raw_tags.setdefault(name, text)

        # GPS coordinates ----------------------------------------------
        lat, lon = cls._gps_to_decimal(exif_dict.get("GPS") or {})
        record.gps_latitude = lat
        record.gps_longitude = lon

    # ------------------------------------------------------------------
    @staticmethod
    def _gps_to_decimal(gps: dict) -> tuple[Optional[float], Optional[float]]:
        """Convert piexif GPS rationals to signed decimal degrees."""
        try:
            def _ratio(value) -> float:
                if isinstance(value, tuple) and len(value) == 2:
                    num, den = value
                    return float(num) / float(den) if den else 0.0
                return float(value)

            lat_ref = gps.get(piexif.GPSIFD.GPSLatitudeRef, "N")
            lon_ref = gps.get(piexif.GPSIFD.GPSLongitudeRef, "E")
            lat_dms = gps.get(piexif.GPSIFD.GPSLatitude)
            lon_dms = gps.get(piexif.GPSIFD.GPSLongitude)
            if not lat_dms or not lon_dms:
                return None, None

            lat = _ratio(lat_dms[0]) + _ratio(lat_dms[1]) / 60 + \
                _ratio(lat_dms[2]) / 3600
            lon = _ratio(lon_dms[0]) + _ratio(lon_dms[1]) / 60 + \
                _ratio(lon_dms[2]) / 3600
            if isinstance(lat_ref, bytes):
                lat_ref = lat_ref.decode(errors="ignore")
            if isinstance(lon_ref, bytes):
                lon_ref = lon_ref.decode(errors="ignore")
            if str(lat_ref).upper().startswith("S"):
                lat = -lat
            if str(lon_ref).upper().startswith("W"):
                lon = -lon
            return round(lat, 6), round(lon, 6)
        except Exception as exc:
            log.debug("GPS conversion failed: %s", exc)
            return None, None

    @staticmethod
    def _as_text(value) -> str:
        """Coerce EXIF values (bytes / tuples / numbers) to clean text."""
        if value is None:
            return ""
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="ignore").strip("\x00").strip()
        if isinstance(value, (tuple, list)):
            parts = [
                MediaForensics._as_text(v)
                for v in value
                if not isinstance(v, tuple)
            ]
            return " ".join(p for p in parts if p)
        if isinstance(value, float):
            return f"{value:.6f}".rstrip("0").rstrip(".")
        return str(value).strip()
