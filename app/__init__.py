"""DNS Sinkhole System for Malware Detection and Traffic Interception.

Three-tier layout:
  Presentation : app/web         (Flask views, Jinja2 templates, Bootstrap, Chart.js)
  Application  : app/interceptor, app/detection, app/feeds, app/alerts, app/plugins
  Data         : app/db          (SQLAlchemy models; SQLite first, PostgreSQL via config)
"""

__version__ = "0.1.0"
