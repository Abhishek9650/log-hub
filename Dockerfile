
FROM python:3.10-slim

WORKDIR /app

COPY . .

CMD ["python", "loghub/main.py"]
