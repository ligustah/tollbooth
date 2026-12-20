# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27.3 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/tollbooth .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/tollbooth /tollbooth
USER 65534:65534
EXPOSE 8923
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s CMD ["/tollbooth", "healthcheck"]
ENTRYPOINT ["/tollbooth"]
