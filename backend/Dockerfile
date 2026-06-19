FROM python:3.12-slim

# nmap doit être installé au niveau système
RUN apt-get update && apt-get install -y --no-install-recommends nmap \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
RUN mkdir -p /app/data

# Le scan SYN nécessite root (ou CAP_NET_RAW)
# En prod, utilisez un utilisateur dédié avec les bonnes capabilities
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
