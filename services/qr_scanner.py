"""
Sheild-X — QR Code Phishing (Quishing) Detection Engine (services/qr_scanner.py)
Decodes embedded QR payloads from images safely using OpenCV / Pillow
and routes any discovered URLs into the Sheild-X detection pipeline.

Security Measures:
  - Memory-safe image processing (10MB upload limit, max 4096x4096px)
  - No automatic navigation or browser opening
  - URL scheme sanitization (rejects javascript:, data:, file:)
  - Multi-engine QR decoding (OpenCV QRCodeDetector + PIL fallback)
  - Multi-type payload classification (URL, Email, Phone, Wi-Fi, Text)
"""

import io
import re
from typing import Dict, Any, Tuple, Optional
import numpy as np
from PIL import Image
import cv2

# Maximum allowed file size in bytes (10 MB)
MAX_QR_IMAGE_BYTES = 10 * 1024 * 1024
# Maximum allowed image dimensions (pixels) to prevent decompression bombs
MAX_IMAGE_DIMENSION = 4096

ALLOWED_IMAGE_FORMATS = {"PNG", "JPEG", "JPG", "WEBP", "BMP", "GIF", "TIFF"}


def validate_qr_image(image_bytes: bytes) -> Tuple[bool, str, Optional[Tuple[int, int]]]:
    """
    Validate image file size, format, and dimensions before processing.
    Returns (is_valid: bool, error_message: str, dimensions: (width, height) | None).
    """
    if not image_bytes:
        return False, "Empty image file provided.", None

    if len(image_bytes) > MAX_QR_IMAGE_BYTES:
        return False, f"Image file size ({len(image_bytes) / (1024*1024):.1f} MB) exceeds 10 MB limit.", None

    try:
        # Open in PIL with safety limits
        Image.MAX_IMAGE_PIXELS = 16 * 1024 * 1024
        with Image.open(io.BytesIO(image_bytes)) as img:
            fmt = (img.format or "").upper()
            if fmt not in ALLOWED_IMAGE_FORMATS:
                return False, f"Unsupported image format ({fmt}). Please upload PNG, JPEG, or WEBP.", None

            w, h = img.size
            if w > MAX_IMAGE_DIMENSION or h > MAX_IMAGE_DIMENSION:
                return False, f"Image dimensions ({w}x{h}) exceed maximum allowed ({MAX_IMAGE_DIMENSION}x{MAX_IMAGE_DIMENSION}).", None

            return True, "", (w, h)
    except Exception as e:
        return False, f"Invalid or corrupted image file: {str(e)[:100]}", None


def identify_qr_payload_type(payload: str) -> Dict[str, Any]:
    """
    Classify the payload type of a decoded QR code.
    Identifies URLs, emails, phone numbers, Wi-Fi setups, and plain text.
    """
    if not payload or not isinstance(payload, str):
        return {
            "type": "empty",
            "type_label": "Empty / Null Payload",
            "extracted_target": "",
            "is_url": False,
            "safety_note": "No content detected in QR code."
        }

    clean = payload.strip()

    # 1. Web URL (HTTP / HTTPS)
    if re.match(r"^https?://[^\s/$.?#].[^\s]*$", clean, re.IGNORECASE):
        return {
            "type": "url",
            "type_label": "Web URL Destination",
            "extracted_target": clean,
            "is_url": True,
            "safety_note": "Standard web destination. Evaluated through Sheild-X 30-feature Random Forest ML pipeline."
        }

    # 2. Email Address or mailto URI
    mailto_match = re.match(r"^mailto:([^\s?]+)", clean, re.IGNORECASE)
    if mailto_match or re.match(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", clean):
        target_email = mailto_match.group(1) if mailto_match else clean
        return {
            "type": "email",
            "type_label": "Email Address (mailto)",
            "extracted_target": target_email,
            "is_url": False,
            "safety_note": f"Contains email address '{target_email}'. Verify sender authenticity before composing messages."
        }

    # 3. Telephone Number or tel URI
    tel_match = re.match(r"^tel:([^\s]+)", clean, re.IGNORECASE)
    if tel_match or re.match(r"^\+?[0-9\s\-()]{7,20}$", clean):
        phone_num = tel_match.group(1) if tel_match else clean
        return {
            "type": "phone",
            "type_label": "Telephone Number (tel)",
            "extracted_target": phone_num,
            "is_url": False,
            "safety_note": f"Encodes phone number '{phone_num}'. Avoid dialling unknown premium or phishing dispatch numbers."
        }

    # 4. Wi-Fi Configuration
    if clean.upper().startswith("WIFI:"):
        return {
            "type": "wifi",
            "type_label": "Wi-Fi Network Configuration",
            "extracted_target": clean,
            "is_url": False,
            "safety_note": "Wi-Fi access credentials. Connecting to untrusted rogue access points can expose traffic to AiTM inspection."
        }

    # 5. SMS / Messaging
    if re.match(r"^(smsto|sms):", clean, re.IGNORECASE):
        return {
            "type": "sms",
            "type_label": "SMS Message Prompt",
            "extracted_target": clean,
            "is_url": False,
            "safety_note": "Pre-filled SMS prompt. Verify recipient before sending messages to prevent carrier billing abuse."
        }

    # 6. Generic Plain Text
    return {
        "type": "plain_text",
        "type_label": "Plain Text Content",
        "extracted_target": clean,
        "is_url": False,
        "safety_note": "Textual information without actionable web URL. Verify manual instructions independently."
    }


def decode_qr_image_bytes(image_bytes: bytes) -> Tuple[bool, str, str, Dict[str, Any]]:
    """
    Decodes a QR code from image bytes with validation and multi-engine fallback.
    Returns (success: bool, decoded_text: str, message: str, payload_info: dict).
    """
    valid, err_msg, dims = validate_qr_image(image_bytes)
    if not valid:
        return False, "", err_msg, {"type": "error", "type_label": "Validation Error", "is_url": False}

    decoded_text = ""
    engine_used = ""

    # 1. First attempt: OpenCV decoding from memory buffer
    try:
        nparr = np.frombuffer(image_bytes, np.uint8)
        img_cv = cv2.imdecode(nparr, cv2.IMREAD_COLOR)

        if img_cv is not None:
            detector = cv2.QRCodeDetector()
            info, points, _ = detector.detectAndDecode(img_cv)
            if info and info.strip():
                decoded_text = info.strip()
                engine_used = "OpenCV Standard Engine"

            if not decoded_text:
                # Pre-processing: Grayscale & Otsu thresholding for high contrast
                gray = cv2.cvtColor(img_cv, cv2.COLOR_BGR2GRAY)
                info_gray, _, _ = detector.detectAndDecode(gray)
                if info_gray and info_gray.strip():
                    decoded_text = info_gray.strip()
                    engine_used = "OpenCV Grayscale Engine"

            if not decoded_text:
                _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY | cv2.THRESH_OTSU)
                info_thresh, _, _ = detector.detectAndDecode(thresh)
                if info_thresh and info_thresh.strip():
                    decoded_text = info_thresh.strip()
                    engine_used = "OpenCV Otsu Adaptive Engine"
    except Exception:
        pass

    # 2. Second attempt: Pillow image loading and conversion
    if not decoded_text:
        try:
            pil_img = Image.open(io.BytesIO(image_bytes))
            pil_img = pil_img.convert("RGB")
            img_np = np.array(pil_img)
            img_cv2 = cv2.cvtColor(img_np, cv2.COLOR_RGB2BGR)

            detector = cv2.QRCodeDetector()
            info_pil, _, _ = detector.detectAndDecode(img_cv2)
            if info_pil and info_pil.strip():
                decoded_text = info_pil.strip()
                engine_used = "Pillow RGB Engine"
        except Exception as pil_err:
            return False, "", f"Image parsing error: {pil_err}", {"type": "error", "is_url": False}

    if not decoded_text:
        return False, "", "No QR code could be detected. Ensure the QR code is clearly visible, in focus, and uncropped.", {
            "type": "none",
            "type_label": "No QR Detected",
            "is_url": False
        }

    # Classify payload type
    payload_info = identify_qr_payload_type(decoded_text)
    payload_info["engine"] = engine_used
    payload_info["dimensions"] = dims

    return True, decoded_text, f"Decoded successfully via {engine_used}.", payload_info


def is_valid_web_url(text: str) -> bool:
    """Check if the decoded text represents a standard web URL."""
    clean = text.strip()
    return bool(re.match(r"^https?://[^\s/$.?#].[^\s]*$", clean, re.IGNORECASE))
