class Ipvp < Formula
  desc "Decentralized dual-stack naming and transport protocol with TLS 1.3 / QUIC pinning"
  homepage "https://github.com/fabriziosalmi/ipvp"
  version "0.6.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/fabriziosalmi/ipvp/releases/download/v#{version}/ipvp-v#{version}-darwin-arm64.tar.gz"
      sha256 "3b5c53b1eb44d7ee32cdb61ccdbae9771fbfd3703b5329d2619a809723795052"
    else
      url "https://github.com/fabriziosalmi/ipvp/releases/download/v#{version}/ipvp-v#{version}-darwin-amd64.tar.gz"
      sha256 "e139f614642c5fe8d124b260d584c3fce35edeebc7acd2b0f4b1d23a47ae1a6b"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/fabriziosalmi/ipvp/releases/download/v#{version}/ipvp-v#{version}-linux-arm64.tar.gz"
      sha256 "d6779756c8250bb40ef46a0cc4760207ab4db5656d6ffab94c9b69cde3d0caa2"
    else
      url "https://github.com/fabriziosalmi/ipvp/releases/download/v#{version}/ipvp-v#{version}-linux-amd64.tar.gz"
      sha256 "637254ee923b67d08024e3d9765686affef1869b818a3a526156f6ab66cff516"
    end
  end

  def install
    bin.install "ipvp"
  end

  test do
    assert_match "ipvp #{version}", shell_output("#{bin}/ipvp version")
  end
end
