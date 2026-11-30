# The prfect server, for Cloudflare Containers (cloud/). The image runs on
# linux/amd64; the Go build cross-compiles, so it builds fast on any machine.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS=linux TARGETARCH=amd64
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go se.swift install.sh ./
COPY web ./web
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /prfect .

# No shell, no package manager: just the binary, CA roots and a non-root user.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /prfect /prfect
WORKDIR /tmp
EXPOSE 8080
# The database lives on scratch disk and is copied to R2 after every change
# (-backup-db); blobs go straight to R2. The Worker answers http://r2.internal
# with its R2 binding, and sets X-Prfect-Client-IP from CF-Connecting-IP.
ENTRYPOINT ["/prfect", "serve", "--addr", ":8080", "--db", "/tmp/prfect.db", \
  "--blobs", "http://r2.internal", "--backup-db", "--client-ip-header", "X-Prfect-Client-IP"]
CMD ["-rp-id", "localhost", "-origin", "http://localhost:8080"]
