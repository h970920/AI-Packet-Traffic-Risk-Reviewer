"""Portfolio web demo entrypoint for Streamlit Community Cloud.

This file intentionally runs the app in DEMO mode so real PCAP/log uploads
are disabled in the public portfolio deployment.
"""
import os

os.environ["APP_MODE"] = "demo"

import app.main  # noqa: F401,E402
