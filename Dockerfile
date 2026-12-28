FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY server.py payments.py manifest-bounty.json queen-of-bounty-pro.html queen-of-bounty-admin.html ./
COPY assets/bounty-ai/ ./assets/bounty-ai/
RUN rm -rf ./assets/bounty-ai/audio ./assets/bounty-ai/video-audio && mkdir -p /app/data
ENV PORT=8765
ENV ADMIN_PASS=888888
EXPOSE 8765
CMD ["python3", "server.py"]
