from sqlalchemy import Column, Integer, String, Float, Text
from ghosttrace.database import Base

class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(String)
    event_type = Column(String)
    process_name = Column(String)
    parent_process_name = Column(String)
    process_chain = Column(String)
    cpu_percent = Column(Float)
    memory_percent = Column(Float)
    network_connections = Column(Integer)
    open_ports = Column(Text)
    file_activity_count = Column(Integer)
    behavior_text = Column(Text)
    ml_score = Column(Float)
    rule_score = Column(Float)
    rag_score = Column(Float)
    ghost_score = Column(Float)
    severity = Column(String)
    rule_hits = Column(Text)
    rag_matches = Column(Text)
    explanation = Column(Text)
    raw_json = Column(Text)

class TrainingSnapshot(Base):
    __tablename__ = "training_snapshots"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(String)
    feature_json = Column(Text)
    behavior_text = Column(Text)

class KBDoc(Base):
    __tablename__ = "kb_docs"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String)
    file_path = Column(String)
    content = Column(Text)
    created_at = Column(String)
