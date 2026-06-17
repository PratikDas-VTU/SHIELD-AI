import argparse
import sys
import json
import logging
from shield.adapters.eml_adapter import EmlAdapter
from shield.core.parser import EmlParser
from shield.core.pipeline import Pipeline
try:
    from tqdm import tqdm
except ImportError:
    tqdm = lambda x, **kwargs: x

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

def main():
    parser = argparse.ArgumentParser(description="SHIELD Core Engine CLI")
    parser.add_argument("--dir", required=True, help="Directory containing .eml files")
    parser.add_argument("--output", default="results.json", help="Output JSON file")
    
    args = parser.parse_args()
    
    adapter = EmlAdapter(args.dir)
    parser_engine = EmlParser()
    pipeline = Pipeline()
    
    results = []
    
    try:
        emails = list(adapter.get_emails())
    except NotADirectoryError as e:
        logger.error(str(e))
        sys.exit(1)
        
    logger.info(f"Found {len(emails)} .eml files in {args.dir}")
    
    for filename, raw_bytes in tqdm(emails, desc="Analyzing emails"):
        try:
            doc = parser_engine.parse(raw_bytes)
            analysis_result = pipeline.run(doc, filename)
            results.append(analysis_result.model_dump())
        except Exception as e:
            logger.error(f"Failed to process {filename}: {e}")
            
    with open(args.output, "w") as f:
        json.dump(results, f, indent=2)
        
    logger.info(f"Analysis complete. Results written to {args.output}")

if __name__ == "__main__":
    main()
