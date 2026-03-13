import os
import logging
import hashlib
import pandas as pd
import numpy as np
from datetime import datetime
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from typing import Dict

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("pipeline.log", encoding="utf-8"),
    ],
)

log = logging.getLogger(__name__)

CSV_PATH = "Sample_Data_Ingestion.csv"

AZURE_SQL_CONN = os.environ.get(
    "AZURE_SQL_CONN",
    "mssql+pyodbc://user:password@server.database.windows.net/neostats_db"
    "?driver=ODBC+Driver+18+for+SQL+Server&Encrypt=yes&TrustServerCertificate=no",
)

FERNET_KEY = os.environ.get("FERNET_KEY", Fernet.generate_key().decode())

def ingest(path: str) -> pd.DataFrame:

    log.info("STEP 1: INGESTION")
    log.info(f"Reading file: {path}")

    required_cols = {
        "Server_ID", "Hostname", "IP_Address", "OS_Type",
        "Server_Location", "CPU_Utilization (%)", "Memory_Usage (%)",
        "Disk_IO (%)", "Network_Traffic_In (MB/s)", "Network_Traffic_Out (MB/s)",
        "Uptime (Hours)", "Downtime (Hours)",
        "Admin_Name", "Admin_Email", "Admin_Phone", "Log_Timestamp",
    }

    try:
        df = pd.read_csv(path, dtype=str)
    except FileNotFoundError:
        log.error("File not found")
        raise

    missing = required_cols - set(df.columns)

    if missing:
        raise ValueError(f"Missing columns: {missing}")

    log.info(f"Rows ingested: {len(df)}")
    log.info(f"Columns found: {len(df.columns)}")

    df["Log_Timestamp"] = pd.to_datetime(
        df["Log_Timestamp"], format="%d-%m-%Y %H:%M", errors="coerce"
    )

    numeric_cols = [
        "CPU_Utilization (%)", "Memory_Usage (%)", "Disk_IO (%)",
        "Network_Traffic_In (MB/s)", "Network_Traffic_Out (MB/s)",
        "Uptime (Hours)", "Downtime (Hours)",
    ]

    for col in numeric_cols:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    log.info("Ingestion completed")

    return df

def validate_quality(df: pd.DataFrame) -> pd.DataFrame:

    log.info("STEP 2: DATA QUALITY")

    df = df.copy()
    df["dq_flags"] = ""

    def flag(mask, label):
        df.loc[mask, "dq_flags"] += label + "|"

    flag(df["CPU_Utilization (%)"] > 100, "CPU>100")
    flag(df["Memory_Usage (%)"] > 100, "MEM>100")
    flag(df["Disk_IO (%)"] > 100, "DISK>100")

    total = df["Uptime (Hours)"] + df["Downtime (Hours)"]
    flag((total < 23) | (total > 25), "UPTIME_MISMATCH")

    numeric_cols = [
        "CPU_Utilization (%)",
        "Memory_Usage (%)",
        "Disk_IO (%)",
        "Network_Traffic_In (MB/s)",
        "Network_Traffic_Out (MB/s)",
    ]

    for col in numeric_cols:

        mask = df[col].isna()

        if mask.any():
            df[col] = df.groupby("Server_Location")[col].transform(
                lambda x: x.fillna(x.median())
            )

    log.info("Data quality validation finished")

    return df

class PIIHandler:

    PII_COLS = ["Admin_Name", "Admin_Email", "Admin_Phone", "IP_Address", "Hostname"]

    def __init__(self, key: str):
        self.fernet = Fernet(key.encode() if isinstance(key, str) else key)

    def encrypt(self, value):

        if pd.isna(value):
            return value

        return self.fernet.encrypt(value.encode()).decode()

    def token(self, value):

        if pd.isna(value):
            return value

        return hashlib.sha256(value.encode()).hexdigest()[:16]

    def encrypt_dataframe(self, df):

        log.info("STEP 3: PII ENCRYPTION")

        df = df.copy()

        for col in self.PII_COLS:

            df[f"{col}_token"] = df[col].apply(self.token)
            df[col] = df[col].apply(self.encrypt)

            log.info(f"Encrypted column: {col}")

        return df

def transform(df: pd.DataFrame) -> Dict[str, pd.DataFrame]:

    log.info("STEP 4: TRANSFORMATION")

    df = df.rename(columns={
        "CPU_Utilization (%)": "cpu_pct",
        "Memory_Usage (%)": "memory_pct",
        "Disk_IO (%)": "disk_io_pct",
        "Network_Traffic_In (MB/s)": "net_in_mbps",
        "Network_Traffic_Out (MB/s)": "net_out_mbps",
        "Uptime (Hours)": "uptime_hours",
        "Downtime (Hours)": "downtime_hours",
    })

    df["availability_pct"] = (
        df["uptime_hours"] /
        (df["uptime_hours"] + df["downtime_hours"]) * 100
    ).round(2)

    df["total_net_mbps"] = df["net_in_mbps"] + df["net_out_mbps"]

    df["health_score"] = (
        100
        - df["cpu_pct"] * 0.30
        - df["memory_pct"] * 0.25
        - df["disk_io_pct"] * 0.20
        - (100 - df["availability_pct"]) * 0.25
    ).clip(0, 100)

    df["severity"] = np.select(
        [
            (df["cpu_pct"] >= 90),
            (df["cpu_pct"] >= 75)
        ],
        ["CRITICAL", "WARNING"],
        default="HEALTHY"
    )

    df["log_date"] = df["Log_Timestamp"].dt.date

    fact = df.copy()

    dim = (
        df.groupby("Hostname")
        .agg(
            os_type=("OS_Type", "first"),
            server_location=("Server_Location", "first"),
            log_count=("Server_ID", "count")
        )
        .reset_index()
    )

    agg = (
        df.groupby(["Hostname", "Server_Location", "log_date"])
        .agg(
            avg_cpu_pct=("cpu_pct", "mean"),
            max_cpu_pct=("cpu_pct", "max"),
            avg_memory_pct=("memory_pct", "mean"),
            total_logs=("Server_ID", "count"),
        )
        .reset_index()
    )

    log.info("Transformation finished")

    return {
        "fact_server_performance": fact,
        "dim_server": dim,
        "agg_server_daily": agg,
    }

def load_to_azure_sql(tables: Dict[str, pd.DataFrame], conn_str: str):

    log.info("STEP 5: LOAD TO DATABASE")

    try:

        engine = create_engine(conn_str)

        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))

        log.info("Connection successful")

    except SQLAlchemyError:

        log.warning("Database unavailable - writing CSV")

        os.makedirs("output", exist_ok=True)

        for name, df in tables.items():
            path = f"output/{name}.csv"
            df.to_csv(path, index=False)
            log.info(f"Saved: {path}")

        return

    for name, df in tables.items():

        df.to_sql(
            name=name,
            con=engine,
            if_exists="replace",
            index=False,
            chunksize=500
        )

        log.info(f"Loaded table: {name}")

def run_pipeline():

    log.info("NEOSTATS DATA PIPELINE START")

    start = datetime.utcnow()

    raw = ingest(CSV_PATH)

    dq = validate_quality(raw)

    pii = PIIHandler(FERNET_KEY)

    encrypted = pii.encrypt_dataframe(dq)

    tables = transform(encrypted)

    load_to_azure_sql(tables, AZURE_SQL_CONN)

    elapsed = (datetime.utcnow() - start).total_seconds()

    log.info(f"Pipeline finished in {elapsed} seconds")

    return tables

if __name__ == "__main__":

    tables = run_pipeline()

    print("\nOUTPUT TABLES")

    for name, df in tables.items():
        print(name, df.shape)