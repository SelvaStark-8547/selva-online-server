FROM python:3.11-slim
WORKDIR /app
COPY selva_admin_server.py /app/selva_admin_server.py
ENV SELVA_ADMIN_PORT=7860
EXPOSE 7860 27946/udp
CMD ["python3", "/app/selva_admin_server.py"]
