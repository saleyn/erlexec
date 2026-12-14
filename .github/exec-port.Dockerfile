# Pin the image index so Docker selects the matching amd64 or arm64 image.
FROM hexpm/erlang:29.2-ubuntu-jammy-20261110@sha256:7f0e7cd08998365f667d5c6e32c90c68e65e77947f148721e0d36ed8db747df9 AS build

RUN apt-get update -qq && apt-get install -y --no-install-recommends g++ make

WORKDIR /build/c_src
COPY . ./
RUN test "$(getconf GNU_LIBC_VERSION)" = "glibc 2.35" && make && ../priv/exec-port --whoami

FROM scratch
COPY --from=build /build/priv/exec-port /exec-port
