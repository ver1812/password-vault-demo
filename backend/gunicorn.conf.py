import logging
import os


class SafeFormatter(logging.Formatter):
    def format(self, record):
        return f"{record.levelname} HTTP worker event"


bind = f"0.0.0.0:{os.environ.get('PORT', '8000')}"
workers = 1
threads = 2
forwarded_allow_ips = ""
accesslog = None
errorlog = "-"
capture_output = False
logconfig_dict = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"safe": {"()": SafeFormatter}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "safe"}},
    "loggers": {"gunicorn.error": {"handlers": ["console"], "propagate": False}},
}
