package vm

import "embed"

// This file pins everything that is not built from this repository. A change causes a new image to be built. See
// test/README.md for how to update the versions.

// baseImage is the unmodified Ubuntu 24.04 cloud image. The checksum was compared with SHA256SUMS, whose signature was
// verified with the key of the Ubuntu cloud images. Released images are not deleted, in contrast to the daily builds.
var baseImage = download{
	URL:    "https://cloud-images.ubuntu.com/releases/noble/release-20261213/ubuntu-24.04-server-cloudimg-amd64.img",
	SHA256: "ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2",
}

// tools are the programs that Ubuntu does not contain. The checksums of tun2socks, gVisor and Firefox are those that the
// projects publish. The others do not publish any, so these are the checksums of the files at the time when they were added.
var tools = []tool{
	{
		download: download{
			URL:    "https://github.com/tun2proxy/slirpnetstack/releases/download/v1.1.0/slirpnetstack-linux-amd64",
			SHA256: "e48028aa304697bb942318752ba5ebd542fa19d7c36191292ad86ee54fcc344f",
		},
		files: map[string]string{"": "slirpnetstack"},
	},
	{
		download: download{
			URL:    "https://github.com/xjasonlyu/tun2socks/releases/download/v2.7.0/tun2socks-linux-amd64.zip",
			SHA256: "a612baa287a3b6de6221f74fd02b442a50888508227ecf51e1288a5ccbb77381",
		},
		files: map[string]string{"tun2socks-linux-amd64": "tun2socks"},
	},
	{
		// runsc needs the programs in gvisor-bin, which must be next to it.
		download: download{
			URL:    "https://storage.googleapis.com/gvisor/releases/release/20261214.0/x86_64/gvisor.tar.bz2",
			SHA256: "b5bd0807826324586e85176de56cecbcd19ef8504fa406f063336c91921c191e",
		},
		files: map[string]string{
			"runsc":                              "runsc",
			"gvisor-bin/checkpointgofer":         "gvisor-bin/checkpointgofer",
			"gvisor-bin/gvisor-proc-umounter":    "gvisor-bin/gvisor-proc-umounter",
			"gvisor-bin/gvisor-sentry-prewarmer": "gvisor-bin/gvisor-sentry-prewarmer",
			"gvisor-bin/gvisor_sentry":           "gvisor-bin/gvisor_sentry",
			"gvisor-bin/runsc-fd-parking":        "gvisor-bin/runsc-fd-parking",
			"gvisor-bin/runsc-metric-server":     "gvisor-bin/runsc-metric-server",
			"gvisor-bin/runsc-netgofer":          "gvisor-bin/runsc-netgofer",
		},
	},
	{
		// The package of Ubuntu only installs a snap, which does not work without snapd.
		download: download{
			URL:    "https://archive.mozilla.org/pub/firefox/releases/153.9.0esr/linux-x86_64/en-US/firefox-153.9.0esr.tar.xz",
			SHA256: "59d3245692ab4522bac50a8fe06d55e5783f95fe0bae9416bc93b113d3d8bc99",
		},
		archive: "firefox.tar.xz",
	},
	{
		// The same applies to Chromium. This is a build of the project itself.
		download: download{
			URL:    "https://commondatastorage.googleapis.com/chromium-browser-snapshots/Linux_x64/1739867/chrome-linux.zip",
			SHA256: "e3dc14d0c796c4cff0a2e67e1d2d384a5228ab7e6adb4d4822d813772e4b8b4b",
		},
		archive: "chromium.zip",
	},
	{
		// One of the documented examples is a sandbox for this program.
		download: download{
			URL:    "https://cdn.zoom.us/prod/7.3.0.7663/zoom_amd64.deb",
			SHA256: "67ce3b2df8f4476793a89fce8a56b7810f98f4c57ef2946e23e43cd9602a7134",
		},
		archive: "zoom.deb",
	},
}

// provisionFiles are copied into the image. provision.sh runs in the guest and installs everything else.
//
//go:embed provision
var provisionFiles embed.FS
