"""Optional offline GeoIP and opt-in AbuseIPDB enrichment."""

from __future__ import annotations

import ipaddress
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


class IPEnricher:
    def __init__(
        self,
        city_database: Path | None = None,
        asn_database: Path | None = None,
        abuseipdb_key: str = "",
        enable_external_lookup: bool = False,
    ) -> None:
        self.city_database = city_database
        self.asn_database = asn_database
        self.abuseipdb_key = abuseipdb_key
        self.enable_external_lookup = enable_external_lookup and bool(abuseipdb_key)
        self.cache: dict[str, tuple[float, dict[str, Any]]] = {}

    def lookup(self, ip: str) -> dict[str, Any]:
        cached = self.cache.get(ip)
        if cached and cached[0] > time.monotonic() - 3600:
            return cached[1]
        result = self._scope(ip)
        if result.get("scope") == "public":
            result.update(self._geoip(ip))
            if self.enable_external_lookup:
                result.update(self._abuseipdb(ip))
        self.cache[ip] = (time.monotonic(), result)
        return result

    @staticmethod
    def _scope(ip: str) -> dict[str, Any]:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return {"scope": "invalid"}
        if address.is_loopback:
            scope = "loopback"
        elif address.is_private:
            scope = "private"
        elif address.is_multicast:
            scope = "multicast"
        elif address.is_global:
            scope = "public"
        else:
            scope = "reserved"
        return {"scope": scope, "ip_version": address.version}

    def _geoip(self, ip: str) -> dict[str, Any]:
        if not any(path and path.exists() for path in (self.city_database, self.asn_database)):
            return {}
        try:
            import geoip2.database
        except ImportError:
            return {"geoip_status": "geoip2 package not installed"}
        result: dict[str, Any] = {}
        try:
            if self.city_database and self.city_database.exists():
                with geoip2.database.Reader(str(self.city_database)) as reader:
                    city = reader.city(ip)
                    result.update({
                        "country": city.country.name,
                        "country_code": city.country.iso_code,
                        "city": city.city.name,
                        "latitude": city.location.latitude,
                        "longitude": city.location.longitude,
                    })
            if self.asn_database and self.asn_database.exists():
                with geoip2.database.Reader(str(self.asn_database)) as reader:
                    asn = reader.asn(ip)
                    result.update({"asn": asn.autonomous_system_number, "organization": asn.autonomous_system_organization})
        except Exception as exc:
            result["geoip_status"] = f"lookup failed: {exc}"[:300]
        return {key: value for key, value in result.items() if value is not None}

    def _abuseipdb(self, ip: str) -> dict[str, Any]:
        query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
        request = urllib.request.Request(
            f"https://api.abuseipdb.com/api/v2/check?{query}",
            headers={"Accept": "application/json", "Key": self.abuseipdb_key, "User-Agent": "HuliNa-Decoy/1.0"},
        )
        try:
            with urllib.request.urlopen(request, timeout=6) as response:
                data = json.loads(response.read(1_000_000).decode("utf-8")).get("data", {})
            return {
                "abuse_confidence_score": data.get("abuseConfidenceScore"),
                "total_reports": data.get("totalReports"),
                "last_reported_at": data.get("lastReportedAt"),
                "usage_type": data.get("usageType"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "is_tor": data.get("isTor"),
                "reputation_source": "AbuseIPDB",
            }
        except Exception as exc:
            return {"reputation_status": f"lookup failed: {exc}"[:300]}
