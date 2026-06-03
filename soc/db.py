from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Boolean
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime
from .config import DB_URL

engine = create_engine(DB_URL, echo=False)
SessionLocal = sessionmaker(bind=engine)

Base = declarative_base()

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    src_ip = Column(String(64))
    dst_ip = Column(String(64))
    src_port = Column(Integer)
    dst_port = Column(Integer)
    protocol = Column(String(16))
    severity = Column(String(16))
    probability = Column(Float)
    is_attack = Column(Boolean)
    feedback_label = Column(String(16), default="UNKNOWN")
    escalated = Column(Boolean, default=False)
    model_version = Column(String(32))


class BlockedIP(Base):
    __tablename__ = "blocked_ips"

    id = Column(Integer, primary_key=True)
    ip = Column(String(64), unique=True)
    reason = Column(String(256))
    block_count = Column(Integer, default=1)
    first_blocked = Column(DateTime, default=datetime.utcnow)
    last_blocked = Column(DateTime, default=datetime.utcnow)


def init_db():
    Base.metadata.create_all(bind=engine)
