# The verifier service as an image. Build it from the top of the repository:
#
#   docker build --platform linux/amd64 -f service/Dockerfile -t zeroproofly-verifier .
#
# The image is for linux/amd64 only, because the library that checks proofs is. On an x64 computer that is what Docker builds anyway. On another, such
# as an Apple one, the build stops without --platform, and the image then runs emulated.

# Built on the platform of the computer that builds, for Linux x64, so that nothing is compiled under emulation.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:20ea3ff66cb468380b277c332b64cf816a385e44179a11f43fbd9385de4b0f60 AS build
# Not a folder named src: the build makes documentation files for every project under such a folder.
WORKDIR /build
ARG TARGETOS TARGETARCH
RUN if [ "$TARGETOS/$TARGETARCH" != linux/amd64 ]; then echo "This image is for linux/amd64 only, and this build is for $TARGETOS/$TARGETARCH. Add: --platform linux/amd64" >&2; exit 1; fi
COPY Directory.Build.props Directory.Build.targets global.json LICENSE ./
COPY src/ src/
COPY service/openapi.yaml service/
COPY service/ZeroProofly.Service/ service/ZeroProofly.Service/
# Without the check for breaking changes, which is for the NuGet packages: it downloads their last release, and the list below would then name that too.
RUN dotnet publish service/ZeroProofly.Service -c Release -r linux-x64 --self-contained false -o /app -p:EnablePackageValidation=false

# The licences of what is inside: ours, and each package's own licence and notices where the package has them. The list names every package and its licence.
RUN set -eu; mkdir -p /app/licenses; cp LICENSE /app/licenses/ZeroProofly.txt; \
    for package in /root/.nuget/packages/*/*/; do \
        name=$(basename "$(dirname "$package")"); version=$(basename "$package"); \
        # What only the build uses. The image has .NET from its base image, with that image's own licences. \
        case "$name" in microsoft.net.illink.tasks|microsoft.netcore.app.*|microsoft.aspnetcore.app.*) continue;; esac; \
        licence=$(sed -n 's:.*<license type="expression">\(.*\)</license>.*:\1:p' "$package"*.nuspec | head -n 1); \
        echo "$name $version ${licence:-see its files, or its page on nuget.org}" >> /app/licenses/packages.txt; \
        for file in "$package"LICENSE* "$package"license* "$package"THIRD-PARTY-NOTICES* "$package"NOTICE*; do \
            if [ -f "$file" ]; then mkdir -p "/app/licenses/$name"; cp "$file" "/app/licenses/$name/"; fi; \
        done; \
    done

# This one has what the proof checker needs. The small "chiseled" one and Alpine do not.
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble@sha256:482bca7e7729e4a3231f67968b91a9ae167943e8d9f1c9b3e8f4ec0216c3afeb
WORKDIR /app
COPY --from=build /app .
# What a registry shows for the image. The first one tells GitHub's registry which repository the image belongs to. The build that is published adds
# the commit and the version.
LABEL org.opencontainers.image.source="https://github.com/magna-nz/zeroproofly" \
      org.opencontainers.image.title="ZeroProofly verifier service" \
      org.opencontainers.image.description="Checks the proofs that a visitor's wallet gives, beside a site in any language."
# The base image asks ASP.NET Core for port 8080. The service has two ports of its own, and would warn that it does not use this setting.
ENV ASPNETCORE_HTTP_PORTS=
# 8080 is for the site's proxy. 8081 is for the site's server only: never publish it to the internet.
EXPOSE 8080 8081
# Not root. The base image has this user.
USER $APP_UID
# The proof checker tries a stored proof before the first answer, so the start may take up to a minute.
HEALTHCHECK --interval=30s --timeout=25s --start-period=90s --start-interval=3s --retries=3 CMD ["/app/zeroproofly-verifier", "health"]
ENTRYPOINT ["/app/zeroproofly-verifier"]
