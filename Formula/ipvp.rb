class Ipvp < Formula
  desc "Decentralized dual-stack naming and transport protocol with TLS 1.3 / QUIC pinning"
  homepage "https://github.com/fabriziosalmi/ipvp"
  version "0.6.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/fabriziosalmi/ipvp/releases/download/v#{version}/ipvp-v#{version}-darwin-arm64.tar.gz"
      sha256 "REPLACE_WITH_DARWIN_ARM64_SHA256"
    else
      url "https://github.com/fabriziosalmi/ipvp/releases/download/v#{version}/ipvp-v#{version}-darwin-amd64.tar.gz"
      sha256 "REPLACE_WITH_DARWIN_AMD64_SHA256"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/fabriziosalmi/ipvp/releases/download/v#{version}/ipvp-v#{version}-linux-arm64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256"
    else
      url "https://github.com/fabriziosalmi/ipvp/releases/download/v#{version}/ipvp-v#{version}-linux-amd64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_AMD64_SHA256"
    end
  end

  def install
    bin.install "ipvp"
  end

  test do
    assert_match "ipvp #{version}", shell_output("#{bin}/ipvp version")
  end
end
