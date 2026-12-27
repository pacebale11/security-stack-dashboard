FROM python:3.13-slim
WORKDIR /app
COPY secalerts ./secalerts
COPY stackdash ./stackdash
RUN useradd --create-home app && mkdir data && chown app data
USER app
VOLUME ["/app/data"]
ENV PYTHONUNBUFFERED=1 DASHBOARD_HOST=0.0.0.0
EXPOSE 8080
CMD ["python", "-m", "stackdash"]
