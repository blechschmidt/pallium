package vm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A system is the image of a distribution for virtual machines, as its users download it. A release of pallium has to work there
// without any preparation. The golden image, in contrast, contains everything that the other tests need.
type system struct {
	download
	// checksumURL is the address of a file with the checksum, if the distribution replaces the image from time to time and does not keep
	// the previous ones. The checksum of the image itself is empty then.
	checksumURL string
}

// systems are the images by their names in the list of shards. All of them contain cloud-init.
var systems = map[string]system{
	"arch": {
		download:    download{URL: "https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2"},
		checksumURL: "https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2.SHA256",
	},
	"centos-8": {
		// The last image of this version.
		download: download{
			URL:    "https://cloud.centos.org/centos/8-stream/x86_64/images/CentOS-Stream-GenericCloud-8-20240603.0.x86_64.qcow2",
			SHA256: "44e9c9adf2e70906ae4731f7f62355ef79bcc582c93edadce522edffb4b4df85",
		},
	},
	// Version 8 does not have package servers any more, so this one is for the installation. Its images are replaced regularly.
	"centos-9": {
		download:    download{URL: "https://cloud.centos.org/centos/9-stream/x86_64/images/CentOS-Stream-GenericCloud-9-latest.x86_64.qcow2"},
		checksumURL: "https://cloud.centos.org/centos/9-stream/x86_64/images/CentOS-Stream-GenericCloud-9-latest.x86_64.qcow2.SHA256SUM",
	},
	"debian-11": {
		download: download{
			URL:    "https://cloud.debian.org/images/cloud/bullseye/20260821-2577/debian-11-generic-amd64-20260821-2577.qcow2",
			SHA256: "bbf31016b35c33ad788dee5db677dcfae304e40ea42c1a3b8e83049f47167be2",
		},
	},
	// The package servers of version 11 are not complete any more, so this one is for the installation.
	"debian-13": {
		download: download{
			URL:    "https://cloud.debian.org/images/cloud/trixie/20261217-2695/debian-13-generic-amd64-20261217-2695.qcow2",
			SHA256: "92a8719093c4412930e76414d0a45cda31015dad9a655654a7b30e5aa59ac745",
		},
	},
	"fedora-45": {
		download: download{
			URL: "https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/" +
				"Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2",
			SHA256: "50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0",
		},
	},
	"opensuse-15.6": {
		// The last image of this version.
		download: download{
			URL: "https://download.opensuse.org/distribution/leap/15.6/appliances/" +
				"openSUSE-Leap-15.6-Minimal-VM.x86_64-15.6.0-Cloud-Build19.146.qcow2",
			SHA256: "0a5720416d423f98aacaa793a57d56ec045e3dd25cd88713952660ad00da53bd",
		},
	},
	"ubuntu-22.04": {
		download: download{
			URL:    "https://cloud-images.ubuntu.com/releases/jammy/release-20261213/ubuntu-22.04-server-cloudimg-amd64.img",
			SHA256: "3b788f8261b332ecda073aae2d3eed458b54a824479c045a4902bc4861932143",
		},
	},
	// This is the base of the golden image.
	"ubuntu-24.04": {download: baseImage},
	"ubuntu-26.04": {
		download: download{
			URL:    "https://cloud-images.ubuntu.com/releases/resolute/release-20261212/ubuntu-26.04-server-cloudimg-amd64.img",
			SHA256: "3deac6366b7ab3a2f0c60e96292362ec707ea245c8a5d3cbdff02f5afaa6f1c0",
		},
	},
}

// Systems returns the names of the distributions on which a shard can run.
func Systems() []string { return slices.Sorted(maps.Keys(systems)) }

// systemImage returns the image of a distribution with new SSH keys, which are stored in a directory.
func (h *Harness) systemImage(ctx context.Context, name, dir string) (*Image, error) {
	s := systems[name]
	if s.checksumURL != "" {
		var err error
		if s.SHA256, err = fetchChecksum(ctx, s.checksumURL); err != nil {
			return nil, fmt.Errorf("get the checksum of the image %s: %w", name, err)
		}
	}
	disk, err := h.fetch(ctx, s.download)
	if err != nil {
		return nil, err
	}
	keys, err := newImageKeys()
	if err != nil {
		return nil, err
	}
	config := newCloudConfig(keys)
	// Arch Linux would wait without a limit until its clock is synchronized over the internet. The other systems do not have this
	// service.
	config.BootCommands = [][]string{{"sh", "-c", "systemctl stop systemd-time-wait-sync.service || true"}}
	userData, metaData := seedFiles("pallium-"+name, config)
	image := &Image{dir: dir, disk: disk, seed: filepath.Join(dir, "seed")}
	return image, errors.Join(
		os.MkdirAll(image.seed, 0o700),
		os.WriteFile(filepath.Join(image.seed, "user-data"), userData, 0o600),
		os.WriteFile(filepath.Join(image.seed, "meta-data"), metaData, 0o600),
		image.saveKeys(keys),
	)
}

const checksumAttempts = 5

// fetchChecksum returns the checksum in a small file on the internet.
func fetchChecksum(ctx context.Context, url string) (string, error) {
	for attempt := 1; ; attempt++ {
		sum, err := fetchChecksumOnce(ctx, url)
		if err == nil || attempt == checksumAttempts || ctx.Err() != nil {
			return sum, err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Duration(attempt) * 2 * time.Second):
		}
	}
}

// checksumFile matches the formats of sha256sum and of "sha256sum --tag". There can be a comment before the checksum.
var checksumFile = regexp.MustCompile(`^(?:#.*\n)?(?:([0-9a-f]{64}) [ *]\S+|SHA256 \(\S+\) = ([0-9a-f]{64}))\s*$`)

func fetchChecksumOnce(ctx context.Context, url string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", url, response.Status)
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, 1000))
	if err != nil {
		return "", err
	}
	match := checksumFile.FindSubmatch(content)
	if match == nil {
		return "", fmt.Errorf("%s does not contain exactly one checksum: %q", url, content)
	}
	return string(match[1]) + string(match[2]), nil
}

// finishBoot waits until cloud-init has done everything, because it changes the system even after the first login is possible.
func (m *machine) finishBoot(ctx context.Context) error {
	if m.image.seed == "" {
		return nil // The golden image starts without cloud-init.
	}
	out, err := m.output(ctx, "cloud-init status --wait --long")
	var failed *commandFailedError
	if errors.As(err, &failed) {
		// It has also ended if it reports an error, such as a missing connection to the internet.
		m.logf("cloud-init has not finished without problems: %s", strings.Join(strings.Fields(out), " "))
		return nil
	}
	return err
}
