import logging
import os
try:
    import geoip2.database
    import geoip2.errors
except ImportError:
    pass

logger = logging.getLogger(__name__)

class GeoIPLookup:
    """
    Production integration with MaxMind GeoLite2.
    """
    def __init__(self, db_path: str = "data/GeoLite2-City.mmdb"):
        self.db_path = db_path
        self.reader = None
        self.is_loaded = False
        self._initialize_db()

    def _initialize_db(self):
        if os.path.exists(self.db_path):
            try:
                self.reader = geoip2.database.Reader(self.db_path)
                self.is_loaded = True
            except Exception as e:
                logger.error(f"Failed to load GeoIP database: {e}")
        else:
            logger.warning(f"GeoIP database not found at {self.db_path}. Geographic baselining disabled.")

    def lookup(self, ip_address: str) -> dict:
        if not ip_address or not self.is_loaded:
            return {"country_iso": "UNKNOWN", "asn": "UNKNOWN"}
            
        try:
            response = self.reader.city(ip_address)
            return {
                "country_iso": response.country.iso_code or "UNKNOWN",
                "asn": "UNKNOWN" # ASN requires the separate GeoLite2-ASN database
            }
        except Exception:
            return {"country_iso": "UNKNOWN", "asn": "UNKNOWN"}
