# The scorer alone: no data, no training tools, no network needed to run.
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY model ./model
RUN pip wheel --no-deps --wheel-dir /wheels .

FROM python:3.13-slim
RUN useradd --create-home --uid 10001 thaghra
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels
USER thaghra
ENTRYPOINT ["thaghra"]
CMD ["--help"]
