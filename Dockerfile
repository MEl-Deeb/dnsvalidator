FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN mkdir /dnsvalidator && \
    useradd --create-home --shell /usr/sbin/nologin dnsvalidator

WORKDIR /dnsvalidator/

# Copy metadata first so dependency installation is cached separately from code.
COPY requirements.txt setup.py README.md MANIFEST.in ./
COPY dnsvalidator ./dnsvalidator

RUN python3 -m pip install --upgrade pip && \
    python3 -m pip install . && \
    chown -R dnsvalidator:dnsvalidator /dnsvalidator

USER dnsvalidator

ENTRYPOINT ["dnsvalidator"]
CMD ["--help"]
