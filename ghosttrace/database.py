from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
import sqlite3
from ghosttrace.utils.paths import DB_PATH

Base = declarative_base()

def get_engine():
    # SQLite URL
    url = f"sqlite:///{DB_PATH}"
    return create_engine(url, connect_args={"check_same_thread": False})

def init_db():
    import ghosttrace.models
    engine = get_engine()
    Base.metadata.create_all(bind=engine)

def get_session():
    engine = get_engine()
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return SessionLocal()
