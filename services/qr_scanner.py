"""
PhishGuard AI 2.0 — QR Code Phishing (Quishing) Detection (services/qr_scanner.py)
Decodes embedded QR payloads from images safely using OpenCV / Pillow
and routes any discovered URLs into the PhishGuard AI detection pipeline.

Security Measures:
  - Memory-safe image processing (10MB upload limit)
  - No automatic navigation or browser opening
  - URL scheme sanitization (rejects javascript:, data:, file:)
  - Multi-engine QR decoding (OpenCV QRCodeDetector + PIL fallback)
"""

import io
import re
from typing import Dict, Any, Tuple, Optional
import numpy as np
from PIL import Image
import cv2

# Maximum allowed file size in bytes (10 MB)
MAX_QR_IMAGE_BYTES = 10 * 1024 * 1024


def decode_qr_image_bytes(image_bytes: bytes) -> Tuple[bool, str, str]:
    """
    Decodes a QR code from image bytes.
    Returns (success: bool, decoded_text: str, error_or_info: str).
    """
    if not image_bytes:
        return False, "", "Empty image file provided."

    if len(image_bytes) > MAX_QR_IMAGE_BYTES:
        return False, "", "Image file exceeds 10 MB limit."

    # 1. First attempt: OpenCV decoding from memory buffer
    try:
        nparr = np.frombuffer(image_bytes, np.uint8)
        img_cv = cv2.imdecode(nparr, cv2.IMREAD_COLOR)

        if img_cv is not None:
            detector = cv2.QRCodeDetector()
            # detectAndDecodeMulti handles both single and multiple QR codes
            decoded_info, points, _ = detector.detectAndDecode(img_cv)
            if decoded_info and decoded_info.strip():
                return True, decoded_info.strip(), "Decoded successfully via OpenCV engine."

            # Try grayscale and Otsu thresholding for low-contrast images
            gray = cv2.cvtColor(img_cv, cv2.COLOR_BGR2GRAY)
            decoded_info_gray, _, _ = detector.detectAndDecode(gray)
            if decoded_info_gray and decoded_info_gray.strip():
                return True, decoded_info_gray.strip(), "Decoded successfully via grayscale pre-processing."

            _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY | cv2.THRESH_OTSU)
            decoded_info_thresh, _, _ = detector.detectAndDecode(thresh)
            if decoded_info_thresh and decoded_info_thresh.strip():
                return True, decoded_info_thresh.strip(), "Decoded successfully via Otsu threshold pre-processing."
    except Exception as cv_err:
        pass

    # 2. Second attempt: Pillow image loading and conversion
    try:
        pil_img = Image.open(io.BytesIO(image_bytes))
        pil_img = pil_img.convert("RGB")
        img_np = np.array(pil_img)
        img_cv2 = cv2.cvtColor(img_np, cv2.COLOR_RGB2BGR)

        detector = cv2.QRCodeDetector()
        decoded_info, _, _ = detector.detectAndDecode(img_cv2)
        if decoded_info and decoded_info.strip():
            return True, decoded_info.strip(), "Decoded successfully via Pillow buffer."
    except Exception as pil_err:
        return False, "", f"Image parsing error: Could not recognize image format ({pil_err})"

    return False, "", "No QR code could be detected in the provided image. Ensure the QR code is clearly visible and well-lit."


def is_valid_web_url(text: str) -> bool:
    """Check if the decoded text represents a standard web URL."""
    clean = text.strip()
    return bool(re.match(r"^https?://[^\s/$.?#].[^\s]*$", clean, re.IGNORECASE))
