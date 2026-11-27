import hashlib
import json
import re
import time
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen


NVD_URL = (
    "https://services.nvd.nist.gov/rest/json/cves/2.0"
)

EPSS_URL = "https://api.first.org/data/v1/epss"

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/"
    "feeds/known_exploited_vulnerabilities.json"
)

CACHE_DIR = (
    Path.home() / ".cache" / "trustgate" / "intelligence"
)

CACHE_TTL = 86400

CVE_PATTERN = re.compile(
    r"\bCVE-\d{4}-\d{4,}\b",
    re.IGNORECASE,
)


def extract_cves(finding):

    values = [
        finding.get("identifier", ""),
        finding.get("vulnerability_id", ""),
        *finding.get("aliases", []),
    ]

    return sorted({
        match.upper()
        for value in values
        for match in CVE_PATTERN.findall(str(value))
    })


class IntelligenceClient:

    def __init__(self, cache_dir=CACHE_DIR):

        self.cache_dir = Path(cache_dir)

        self.cache_dir.mkdir(
            parents=True,
            exist_ok=True,
            mode=0o700,
        )

        self.last_nvd_request = None

    def get_json(self, url, nvd=False):

        key = hashlib.sha256(
            url.encode()
        ).hexdigest()

        cache_file = self.cache_dir / f"{key}.json"

        try:
            if (
                cache_file.is_file()
                and time.time() - cache_file.stat().st_mtime
                < CACHE_TTL
            ):
                return json.loads(
                    cache_file.read_text()
                )

        except (OSError, ValueError):
            pass

        if nvd:

            if self.last_nvd_request is not None:

                elapsed = (
                    time.monotonic() - self.last_nvd_request
                )

                time.sleep(max(0, 6.1 - elapsed))

            self.last_nvd_request = time.monotonic()

        request = Request(
            url,
            headers={
                "User-Agent": "TrustGate/0.6.0",
                "Accept": "application/json",
            },
        )

        with urlopen(request, timeout=30) as response:

            raw = response.read(25 * 1024 * 1024 + 1)

            if len(raw) > 25 * 1024 * 1024:
                raise RuntimeError(
                    "Intelligence response exceeds size limit"
                )

            data = json.loads(raw)

        try:
            cache_file.write_text(
                json.dumps(data),
                encoding="utf-8",
            )

        except OSError:
            pass

        return data

    def fetch_kev(self):

        data = self.get_json(KEV_URL)

        records = data["vulnerabilities"]

        if not isinstance(records, list) or not records:
            raise RuntimeError("Invalid CISA KEV catalog")

        return {
            item["cveID"].upper(): {
                "date_added": item.get("dateAdded"),
                "due_date": item.get("dueDate"),
                "required_action": item.get("requiredAction"),
                "ransomware_use": item.get(
                    "knownRansomwareCampaignUse"
                ),
            }
            for item in records
        }

    def fetch_epss(self, cves):

        results = {}

        for index in range(0, len(cves), 50):

            batch = cves[index:index + 50]

            url = EPSS_URL + "?" + urlencode({
                "cve": ",".join(batch),
                "limit": 100,
            })

            try:
                data = self.get_json(url)

                if data.get("status") != "OK":
                    raise RuntimeError(
                        "EPSS API reported an error"
                    )

                rows = data["data"]

                if not isinstance(rows, list):
                    raise RuntimeError(
                        "Invalid EPSS response"
                    )

                parsed = {}

                for item in rows:

                    score = float(item["epss"])
                    percentile = float(item["percentile"])

                    if not (
                        0 <= score <= 1
                        and 0 <= percentile <= 1
                    ):
                        raise RuntimeError(
                            "Invalid EPSS probability"
                        )

                    parsed[item["cve"].upper()] = {
                        "status": "available",
                        "score": score,
                        "percentile": percentile,
                        "date": item.get("date"),
                    }

                for cve in batch:

                    results[cve] = parsed.get(
                        cve,
                        {"status": "not_listed"},
                    )

            except Exception:

                for cve in batch:

                    results[cve] = {
                        "status": "error"
                    }

        return results

    def fetch_nvd(self, cve):

        url = NVD_URL + "?" + urlencode({
            "cveId": cve
        })

        data = self.get_json(url, nvd=True)

        records = data["vulnerabilities"]

        for record in records:

            details = record["cve"]

            if details["id"].upper() != cve:
                continue

            if details.get("vulnStatus") == "Rejected":
                return {"status": "rejected"}

            metrics = details.get("metrics", {})

            for metric_name in (
                "cvssMetricV40",
                "cvssMetricV31",
                "cvssMetricV30",
                "cvssMetricV2",
            ):

                candidates = []

                for metric in metrics.get(
                    metric_name, []
                ):

                    cvss = metric["cvssData"]
                    score = float(cvss["baseScore"])

                    if 0 <= score <= 10:

                        candidates.append((
                            metric,
                            cvss,
                            score,
                        ))

                if candidates:

                    metric, cvss, score = max(
                        candidates,
                        key=lambda item: (
                            item[0].get("source") == "nvd@nist.gov",
                            item[0].get("type") == "Primary",
                            item[2],
                        ),
                    )

                    return {
                        "status": "available",
                        "cvss_score": score,
                        "cvss_version": cvss.get("version"),
                        "cvss_vector": cvss.get("vectorString"),
                        "metric_source": metric.get("source"),
                        "published": details.get("published"),
                        "last_modified": details.get(
                            "lastModified"
                        ),
                    }

            return {
                "status": "no_cvss",
                "published": details.get("published"),
            }

        return {"status": "not_found"}

    def collect(self, cves, nvd_limit=8):

        cves = sorted(set(cves))

        if not cves:
            return {}

        try:
            kev = self.fetch_kev()
            kev_available = True

        except Exception:
            kev = {}
            kev_available = False

        epss = self.fetch_epss(cves)

        ordered = sorted(
            cves,
            key=lambda cve: (
                cve in kev,
                epss.get(cve, {}).get("score", -1),
            ),
            reverse=True,
        )

        intelligence = {}

        for cve in ordered:

            intelligence[cve] = {
                "cve": cve,
                "nvd": {"status": "not_requested"},
                "epss": epss.get(
                    cve,
                    {"status": "not_listed"},
                ),
                "kev": {
                    "status": (
                        "available" if kev_available
                        else "error"
                    ),
                    "listed": (
                        cve in kev if kev_available
                        else None
                    ),
                    "details": kev.get(cve),
                },
            }

        for cve in ordered[:nvd_limit]:

            try:
                intelligence[cve]["nvd"] = (
                    self.fetch_nvd(cve)
                )

            except Exception:

                intelligence[cve]["nvd"] = {
                    "status": "error"
                }

                # Avoid repeatedly querying a failing API.
                break

        return intelligence
