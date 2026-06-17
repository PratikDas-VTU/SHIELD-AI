from sqlalchemy import create_engine, Column, String, Float, Boolean, JSON, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy.dialects.postgresql import JSONB
from datetime import datetime

# Allow fallback to SQLite for local development if Postgres is unavailable
DATABASE_URL = "sqlite:///shield_shadow.db" # Default fallback
# In production, it would be "postgresql://user:pass@localhost:5432/shield"

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class ShadowVerdict(Base):
    __tablename__ = "shadow_verdicts"
    
    document_id = Column(String, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    final_verdict = Column(String, index=True)
    prediction_score = Column(Float)
    model_version = Column(String)
    schema_version = Column(String)
    
    # Use JSON for sqlite compatibility, normally JSONB for postgres
    feature_vector = Column(JSON)
    shap_explanations = Column(JSON)
    artifact_references = Column(JSON)
    
    needs_review = Column(Boolean, default=False)
    analyst_label = Column(String, nullable=True)  # e.g., 'TruePositive', 'FalsePositive'

    # B.3: Dual-path fusion comparison columns
    fallback_verdict = Column(String, nullable=True)
    fallback_score = Column(Float, nullable=True)
    xgboost_shadow_verdict = Column(String, nullable=True)
    xgboost_shadow_score = Column(Float, nullable=True)

    # Phase A.2: Detonation Enrichment Columns
    detonation_completed_at = Column(DateTime, nullable=True)
    link_risk_score = Column(Float, nullable=True)
    enriched_fallback_verdict = Column(String, nullable=True)
    enriched_fallback_score = Column(Float, nullable=True)
    enriched_xgboost_verdict = Column(String, nullable=True)
    enriched_xgboost_score = Column(Float, nullable=True)



# Create tables
Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
