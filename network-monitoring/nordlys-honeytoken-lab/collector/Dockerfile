FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py activity.py logview.py security.py private_logs.py logtail.py visit_summary.py ./
COPY static ./static
CMD ["python", "-u", "app.py"]
