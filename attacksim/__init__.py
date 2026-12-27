"""Benign attack simulation against this project's own honeypot only (runs on hpsoc-attacker).

Every connection goes through attacksim.guard: the target must be exactly the configured
honeypot address inside the lab subnet, and the source must be one of the attacker VM's own
lab addresses. "Pattern only" steps send strings; nothing malicious exists behind them.
"""
