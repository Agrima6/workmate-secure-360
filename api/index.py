"""Vercel entry point: every request that is not a static file in public/ comes here."""
import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server"))
import app

app.init_serverless()


class handler(app.Handler):          # Vercel looks for a class named "handler"
    pass
