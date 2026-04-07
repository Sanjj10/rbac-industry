FROM python:3.11-slim

WORKDIR /app

# Install deps first (cached layer)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy app
COPY . .

# Create instance dir for SQLite
RUN mkdir -p instance

ENV FLASK_ENV=production
ENV SECRET_KEY=change-me-in-production
ENV JWT_SECRET_KEY=change-jwt-key-in-production

EXPOSE 8080

CMD ["python", "run.py"]
