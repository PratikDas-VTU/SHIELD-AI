import os
import shutil
from abc import ABC, abstractmethod

class ArtifactStore(ABC):
    @abstractmethod
    def save_artifact(self, document_id: str, artifact_type: str, extension: str, content: bytes) -> str:
        """
        Saves an artifact and returns its abstract URI.
        artifact_type: e.g. 'dom', 'screenshot', 'qr_payload'
        """
        pass

class LocalArtifactStore(ArtifactStore):
    def __init__(self, base_dir: str = "artifacts"):
        self.base_dir = base_dir
        if not os.path.exists(self.base_dir):
            os.makedirs(self.base_dir, exist_ok=True)
            
    def save_artifact(self, document_id: str, artifact_type: str, extension: str, content: bytes) -> str:
        filename = f"{document_id}_{artifact_type}.{extension}"
        filepath = os.path.join(self.base_dir, filename)
        
        with open(filepath, "wb") as f:
            f.write(content)
            
        return f"local://{filepath}"
