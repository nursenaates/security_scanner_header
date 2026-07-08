import requests
import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse
import ipaddress

SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "score": 25,
        "severity": {"tr": "Yüksek", "en": "High"},
        "description": {
            "tr": "XSS ve veri enjeksiyonu saldırılarına karşı koruma sağlar.",
            "en": "Helps protect against XSS and data injection attacks."
        },
        "fix": {
            "tr": "Content-Security-Policy: default-src 'self'; frame-ancestors 'none';",
            "en": "Content-Security-Policy: default-src 'self'; frame-ancestors 'none';"
        }
    },
    "Strict-Transport-Security": {
        "score": 20,
        "severity": {"tr": "Yüksek", "en": "High"},
        "description": {
            "tr": "Tarayıcıyı siteye sadece HTTPS üzerinden bağlanmaya zorlar.",
            "en": "Forces the browser to connect to the site only over HTTPS."
        },
        "fix": {
            "tr": "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            "en": "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
        }
    },
    "X-Frame-Options": {
        "score": 15,
        "severity": {"tr": "Orta", "en": "Medium"},
        "description": {
            "tr": "Clickjacking saldırılarına karşı koruma sağlar.",
            "en": "Helps protect against clickjacking attacks."
        },
        "fix": {
            "tr": "X-Frame-Options: DENY",
            "en": "X-Frame-Options: DENY"
        }
    },
    "X-Content-Type-Options": {
        "score": 15,
        "severity": {"tr": "Orta", "en": "Medium"},
        "description": {
            "tr": "Tarayıcının dosya türünü yanlış yorumlamasını engeller.",
            "en": "Prevents the browser from incorrectly interpreting file types."
        },
        "fix": {
            "tr": "X-Content-Type-Options: nosniff",
            "en": "X-Content-Type-Options: nosniff"
        }
    },
    "Referrer-Policy": {
        "score": 15,
        "severity": {"tr": "Düşük", "en": "Low"},
        "description": {
            "tr": "Başka sitelere gönderilen referrer bilgisini sınırlar.",
            "en": "Limits the referrer information sent to other websites."
        },
        "fix": {
            "tr": "Referrer-Policy: strict-origin-when-cross-origin",
            "en": "Referrer-Policy: strict-origin-when-cross-origin"
        }
    },
    "Permissions-Policy": {
        "score": 10,
        "severity": {"tr": "Düşük", "en": "Low"},
        "description": {
            "tr": "Kamera, mikrofon, konum gibi tarayıcı izinlerini sınırlar.",
            "en": "Restricts browser permissions such as camera, microphone and geolocation."
        },
        "fix": {
            "tr": "Permissions-Policy: camera=(), microphone=(), geolocation=()",
            "en": "Permissions-Policy: camera=(), microphone=(), geolocation=()"
        }
    }
}

def is_local_or_private_ip(hostname):
    """SSRF Koruması: Localhost veya özel IP adreslerini engeller."""
    try:
        ip = socket.gethostbyname(hostname)
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private or ip_obj.is_loopback
    except Exception:
        return False

def analyze_header_quality(header, value):
    if not value or value == "-":
        return {
            "quality": {"tr": "Eksik", "en": "Missing"},
            "quality_note": {
                "tr": "Bu güvenlik başlığı bulunamadı.",
                "en": "This security header was not found."
            }
        }

    value_lower = value.lower()

    if header == "Content-Security-Policy":
        if "unsafe-inline" in value_lower or "unsafe-eval" in value_lower:
            return {
                "quality": {"tr": "Zayıf", "en": "Weak"},
                "quality_note": {
                    "tr": "CSP mevcut ancak unsafe-inline veya unsafe-eval içeriyor. Bu durum XSS riskini artırabilir.",
                    "en": "CSP is present but contains unsafe-inline or unsafe-eval. This may increase XSS risk."
                }
            }
        if "default-src" not in value_lower:
            return {
                "quality": {"tr": "Zayıf", "en": "Weak"},
                "quality_note": {
                    "tr": "CSP mevcut ancak default-src direktifi bulunmuyor.",
                    "en": "CSP is present but the default-src directive is missing."
                }
            }

    if header == "Strict-Transport-Security":
        if "max-age" not in value_lower:
            return {
                "quality": {"tr": "Zayıf", "en": "Weak"},
                "quality_note": {
                    "tr": "HSTS mevcut ancak max-age değeri belirtilmemiş.",
                    "en": "HSTS is present but the max-age value is not specified."
                }
            }
        try:
            max_age_part = value_lower.split("max-age=")[1].split(";")[0].strip()
            max_age = int(max_age_part)
            if max_age < 31536000:
                return {
                    "quality": {"tr": "Zayıf", "en": "Weak"},
                    "quality_note": {
                        "tr": "HSTS max-age değeri 1 yıldan düşük. Önerilen değer en az 31536000 saniyedir.",
                        "en": "HSTS max-age is lower than 1 year. The recommended value is at least 31536000 seconds."
                    }
                }
        except Exception:
            return {
                "quality": {"tr": "Zayıf", "en": "Weak"},
                "quality_note": {
                    "tr": "HSTS max-age değeri okunamadı.",
                    "en": "The HSTS max-age value could not be parsed."
                }
            }

    if header == "X-Frame-Options":
        if value_lower not in ["deny", "sameorigin"]:
            return {
                "quality": {"tr": "Zayıf", "en": "Weak"},
                "quality_note": {
                    "tr": "X-Frame-Options değeri DENY veya SAMEORIGIN olmalıdır.",
                    "en": "X-Frame-Options should be DENY or SAMEORIGIN."
                }
            }

    if header == "X-Content-Type-Options":
        if value_lower != "nosniff":
            return {
                "quality": {"tr": "Zayıf", "en": "Weak"},
                "quality_note": {
                    "tr": "X-Content-Type-Options değeri nosniff olmalıdır.",
                    "en": "X-Content-Type-Options should be nosniff."
                }
            }

    if header == "Referrer-Policy":
        safe_values = ["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"]
        if value_lower not in safe_values:
            return {
                "quality": {"tr": "Zayıf", "en": "Weak"},
                "quality_note": {
                    "tr": "Referrer-Policy değeri daha güvenli bir politika ile değiştirilebilir.",
                    "en": "The Referrer-Policy value can be replaced with a safer policy."
                }
            }

    return {
        "quality": {"tr": "İyi", "en": "Good"},
        "quality_note": {
            "tr": "Bu başlık uygun görünüyor.",
            "en": "This header looks properly configured."
        }
    }

def normalize_url(url):
    if not url.startswith(("http://", "https://")):
        return "https://" + url
    return url

def get_hostname(url):
    parsed_url = urlparse(url)
    return parsed_url.netloc.split(":")[0]

def check_ssl(hostname):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

        expire_date = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        remaining_days = (expire_date - datetime.now(timezone.utc)).days

        if remaining_days > 60:
            risk = {"tr": "Düşük", "en": "Low"}
        elif remaining_days > 15:
            risk = {"tr": "Orta", "en": "Medium"}
        else:
            risk = {"tr": "Yüksek", "en": "High"}

        return {
            "valid": True,
            "status": {"tr": "Geçerli", "en": "Valid"},
            "expire_date": expire_date.strftime("%Y-%m-%d"),
            "remaining_days": remaining_days,
            "risk": risk,
            "message": {
                "tr": "SSL sertifikası geçerli görünüyor.",
                "en": "The SSL certificate appears to be valid."
            }
        }
    except Exception:
        return {
            "valid": False,
            "status": {"tr": "Geçersiz", "en": "Invalid"},
            "expire_date": "-",
            "remaining_days": "-",
            "risk": {"tr": "Yüksek", "en": "High"},
            "message": {
                "tr": "SSL sertifikası alınamadı veya geçersiz görünüyor.",
                "en": "The SSL certificate could not be retrieved or appears invalid."
            }
        }

def get_grade(score):
    if score >= 85: return "A"
    elif score >= 70: return "B"
    elif score >= 50: return "C"
    elif score >= 30: return "D"
    return "F"

def get_risk_level(score):
    if score >= 80: return {"tr": "Düşük Risk", "en": "Low Risk"}
    elif score >= 50: return {"tr": "Orta Risk", "en": "Medium Risk"}
    return {"tr": "Yüksek Risk", "en": "High Risk"}

def scan_headers(url):
    url = normalize_url(url)
    hostname = get_hostname(url)

    if is_local_or_private_ip(hostname):
        return {
            "error": {
                "tr": "Yerel veya özel IP adreslerinin taranmasına izin verilmiyor.",
                "en": "Scanning local or private IP addresses is not allowed."
            }
        }

    # Gerçekçi bir tarayıcı taklidi (Cloudflare vb. engelleri aşmak için)
    headers_request = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    }

    try:
        response = requests.get(url, headers=headers_request, timeout=8, allow_redirects=True)
        headers = response.headers
    except requests.RequestException as e:
        return {
            "error": {
                "tr": f"Siteye erişilemedi: {e}",
                "en": f"Could not reach the website: {e}"
            }
        }

    results = []
    total_score = 0
    max_score = sum(item["score"] for item in SECURITY_HEADERS.values())

    for header, data in SECURITY_HEADERS.items():
        exists = header in headers
        value = headers.get(header, "-")
        quality_result = analyze_header_quality(header, value)
        quality_tr = quality_result["quality"]["tr"]

        if exists and quality_tr == "İyi":
            total_score += data["score"]
        elif exists and quality_tr == "Zayıf":
            total_score += data["score"] // 2

        fix_value = data["fix"] if (not exists or quality_tr != "İyi") else None

        results.append({
            "header": header,
            "status": {"tr": "Var", "en": "Present"} if exists else {"tr": "Eksik", "en": "Missing"},
            "value": value,
            "score": data["score"] if exists else 0,
            "severity": data["severity"],
            "description": data["description"],
            "fix": fix_value,
            "quality": quality_result["quality"],
            "quality_note": quality_result["quality_note"]
        })

    percentage = round((total_score / max_score) * 100)
    final_hostname = get_hostname(response.url)
    ssl_info = check_ssl(final_hostname)

    return {
        "url": response.url,
        "hostname": final_hostname,
        "status_code": response.status_code,
        "score": percentage,
        "grade": get_grade(percentage),
        "risk_level": get_risk_level(percentage),
        "ssl": ssl_info,
        "results": results
    }
