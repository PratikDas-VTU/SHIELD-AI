import re
import logging
try:
    import spacy
except ImportError:
    spacy = None

logger = logging.getLogger(__name__)

class FinancialExtractor:
    _nlp = None

    @classmethod
    def _get_nlp(cls):
        if cls._nlp is None and spacy is not None:
            try:
                cls._nlp = spacy.load("en_core_web_sm")
            except OSError:
                logger.warning("SpaCy en_core_web_sm not installed. Beneficiary NER disabled.")
        return cls._nlp

    @staticmethod
    def validate_aba_routing(routing_number: str) -> bool:
        """ Validates a 9-digit ABA routing transit number using the Mod-10 checksum algorithm. """
        if not re.match(r'^\d{9}$', routing_number): return False
        n = [int(x) for x in routing_number]
        checksum = (3 * (n[0] + n[3] + n[6]) + 7 * (n[1] + n[4] + n[7]) + 1 * (n[2] + n[5] + n[8])) % 10
        return checksum == 0

    @staticmethod
    def validate_iban(iban: str) -> bool:
        """ Validates an IBAN using the Mod-97 checksum algorithm. """
        iban = iban.replace(" ", "").upper()
        if not re.match(r'^[A-Z]{2}\d{2}[A-Z0-9]{1,30}$', iban): return False
        rearranged = iban[4:] + iban[:4]
        try:
            numeric_iban = int(''.join(str(int(ch, 36)) if ch.isalpha() else ch for ch in rearranged))
            return numeric_iban % 97 == 1
        except Exception:
            return False

    @staticmethod
    def extract_entities(text: str) -> list:
        found = set()
        text_upper = text.upper()
        
        # ABA Routing
        chunks = text.lower().split()
        keywords = ["routing", "rtn", "aba", "transit", "swift", "iban", "account"]
        for i, word in enumerate(chunks):
            if any(k in word for k in keywords):
                for j in range(max(0, i-5), min(len(chunks), i+5)):
                    cleaned = re.sub(r'\D', '', chunks[j])
                    if len(cleaned) == 9 and FinancialExtractor.validate_aba_routing(cleaned):
                        found.add(cleaned)
                        
        # IBAN
        ibans = re.findall(r'[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}', text_upper)
        for iban in ibans:
            if FinancialExtractor.validate_iban(iban):
                found.add(iban.replace(" ", ""))
                
        # IFSC
        ifscs = re.findall(r'[A-Z]{4}0[A-Z0-9]{6}', text_upper)
        for ifsc in ifscs:
            found.add(ifsc)
            
        # Beneficiary NER Pipeline
        nlp = FinancialExtractor._get_nlp()
        if nlp:
            beneficiary_keywords = ["payable to", "beneficiary", "account name", "fbo"]
            text_lower = text.lower()
            for kw in beneficiary_keywords:
                for match in re.finditer(kw, text_lower):
                    start_idx = match.end()
                    search_window = text[start_idx:start_idx+100]
                    window_doc = nlp(search_window)
                    for ent in window_doc.ents:
                        if ent.label_ in ["ORG", "PERSON"]:
                            found.add(ent.text.strip())
                            break # Append the closest entity and exit
                            
        return list(found)
