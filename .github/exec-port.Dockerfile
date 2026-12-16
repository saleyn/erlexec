# Build on the oldest hexpm/erlang image that publishes OTP 28: Ubuntu 20.04, glibc 2.31.
# GLIBC_MIN must equal precompiled_min_glibc in src/erlexec.app.src; the workflow passes it.
# OTP 29 has no image on this base. The build only needs erl for the ERL_CXXFLAGS and
# ERL_LDFLAGS paths and for erl_interface, so OTP 28 is used here.
# Pin the image index so Docker selects the matching amd64 or arm64 image.
FROM hexpm/erlang:28.4.3-ubuntu-focal-20250404@sha256:ab2aff9706f46a78f5931ca7d23d8f137904493766737a7af243c6ec6681b0b1 AS build

# libcap-dev enables the Linux capability feature (Makefile checks for sys/capability.h).
RUN apt-get update -qq && apt-get install -y --no-install-recommends g++ make libcap-dev

# Link libstdc++ and libgcc statically, so the binary depends only on glibc and libcap at run time.
# Set through the environment: a command-line LDFLAGS would replace the Makefile's own flags.
ENV LDFLAGS="-static-libstdc++ -static-libgcc"

ARG GLIBC_MIN
RUN test -n "$GLIBC_MIN" && test "$(getconf GNU_LIBC_VERSION)" = "glibc $GLIBC_MIN"

WORKDIR /build/c_src
COPY . ./
RUN make && ../priv/exec-port --whoami

FROM scratch
COPY --from=build /build/priv/exec-port /exec-port
