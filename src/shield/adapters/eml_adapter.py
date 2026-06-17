import os
import glob
import logging
from typing import Iterator, Tuple

logger = logging.getLogger(__name__)

class EmlAdapter:
    def __init__(self, directory: str):
        self.directory = directory

    def get_emails(self) -> Iterator[Tuple[str, bytes]]:
        """
        Iterates over all .eml files in the target directory.
        Yields a tuple of (filename, raw_bytes).
        """
        if not os.path.isdir(self.directory):
            raise NotADirectoryError(f"{self.directory} is not a valid directory")
        
        search_pattern = os.path.join(self.directory, "**", "*.eml")
        for filepath in glob.iglob(search_pattern, recursive=True):
            try:
                with open(filepath, 'rb') as f:
                    raw_bytes = f.read()
                filename = os.path.basename(filepath)
                yield filename, raw_bytes
            except Exception as e:
                logger.error(f"Error reading file {filepath}: {e}")
