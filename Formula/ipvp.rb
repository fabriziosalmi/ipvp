class Ipvp < Formula
  desc "Decentralized dual-stack naming and transport protocol with TLS 1.3 / QUIC pinning"
  homepage "https://github.com/fabriziosalmi/ipvp"
  version "0.7.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/fabriziosalmi/ipvp/releases/download/v#{version}/ipvp-v#{version}-darwin-arm64.tar.gz"
      sha256 "c77f5522932e6334a4b5e5c24653e6254e9686cc1e9c975eb01991e9b4ab99bd"
    else
      url "https://github.com/fabriziosalmi/ipvp/releases/download/v#{version}/ipvp-v#{version}-darwin-amd64.tar.gz"
      sha256 "3752baaf8e773cc9a8677581d1530bbaf006a7ca12b291eafc8d2a825654980a"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/fabriziosalmi/ipvp/releases/download/v#{version}/ipvp-v#{version}-linux-arm64.tar.gz"
      sha256 "fb76b8b183b12394c6073e9ff231284302f506fa67d504d660b7dd2f4c92caba"
    else
      url "https://github.com/fabriziosalmi/ipvp/releases/download/v#{version}/ipvp-v#{version}-linux-amd64.tar.gz"
      sha256 "e42076eb2c5548ae768821e10eda0f1b81b4715d68108d09abb105d26acedc6a"
    end
  end

  def install
    bin.install "ipvp"
  end

  test do
    assert_match "ipvp #{version}", shell_output("#{bin}/ipvp version")
  end
end
