#!/bin/bash

# RDNSx Docker Build Script

set -e

echo "🐳 Building RDNSx Docker image..."

# Build the Docker image using docker/Dockerfile from repository root
docker build -f docker/Dockerfile -t rdnsx:latest -t telcosec/rdnsx:latest .

echo "✅ Build complete!"
echo ""
echo "🚀 Run RDNSx:"
echo "   docker run --rm rdnsx:latest --help"
echo ""
echo "📝 Examples:"
echo "   # Basic DNS query with host networking"
echo "   echo 'example.com' | docker run --rm --network host -i rdnsx:latest --resolvers '8.8.8.8:53' query"
echo ""
echo "   # Multiple domains with host networking"
echo "   echo -e 'google.com\\ncloudflare.com' | docker run --rm --network host -i rdnsx:latest --resolvers '8.8.8.8,1.1.1.1' query"
echo ""
echo "   # Subdomain enumeration (host networking + wordlist)"
echo "   docker run --rm --network host -v \"\$(pwd)/wordlists:/app/wordlists:ro\" rdnsx:latest --resolvers '8.8.8.8:53' bruteforce -d example.com -w /app/wordlists/subdomains.txt"
echo ""
echo "   # With docker compose"
echo "   docker compose -f docker/docker-compose.yml run --rm rdnsx query example.com -a"
