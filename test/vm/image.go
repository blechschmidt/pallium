package vm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// TestUser is the unprivileged user in the guest. sudo does not ask for a password.
	TestUser = "tester"

	// imageVersion is part of the key of an image. Increase it when the code of this package changes in a way that
	// requires new images.
	imageVersion = 1

	// diskSize is the size of the file system in the guest. The image contains only the used part.
	diskSize = "16G"

	// The provisioning is a single process most of the time, so more CPUs do not help.
	provisionCPUs    = 2
	provisionMemory  = 2048 // MiB
	provisionTimeout = 45 * time.Minute
)

// Image is a disk image from which virtual machines start. They never modify it.
type Image struct {
	dir  string // with the SSH keys
	disk string // path of the disk image
	// seed is the directory with the configuration of cloud-init, if the machines still need it.
	seed      string
	clientKey ssh.Signer
	hostKey   ssh.PublicKey
}

// Dir returns the directory of the image. It also contains the SSH key and a list of the installed packages.
func (i *Image) Dir() string { return i.dir }

// The names of the files with the SSH keys.
const (
	clientKeyFile = "id_ed25519"
	hostKeyFile   = "ssh_host_ed25519_key.pub"
)

// imageManifest describes how an image was created.
type imageManifest struct {
	Key       string    `json:"key"`
	Created   time.Time `json:"created"`
	Seconds   int       `json:"seconds"`
	QEMU      string    `json:"qemu"`
	Accel     string    `json:"accelerator"`
	BaseImage string    `json:"base_image"`
}

// ImageKey identifies the content of the image. It changes if one of the pinned versions or a file in the directory
// provision changes.
func ImageKey() string {
	hash := sha256.New()
	encoder := json.NewEncoder(hash)
	encoder.Encode([]any{imageVersion, diskSize, baseImage})
	for _, t := range tools {
		encoder.Encode([]any{t.download, t.files, t.archive})
	}
	err := fs.WalkDir(provisionFiles, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := provisionFiles.ReadFile(name)
		encoder.Encode([]any{name, content})
		return err
	})
	if err != nil {
		panic(err) // the files are part of the program
	}
	return hex.EncodeToString(hash.Sum(nil))[:16]
}

// Image returns the image that belongs to this version of the package. If it does not exist, it is created, which takes
// about ten minutes without hardware virtualization.
func (h *Harness) Image(ctx context.Context) (*Image, error) {
	key := ImageKey()
	dir := h.path("images", key)
	if image, err := loadImage(dir); !errors.Is(err, fs.ErrNotExist) {
		return image, err
	}
	lock, err := h.lock(ctx, dir+".lock", "creating the image "+key)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if image, err := loadImage(dir); !errors.Is(err, fs.ErrNotExist) {
		return image, err
	}

	h.logf("Creating the image %s. This is necessary only once.", key)
	start := time.Now()
	tmp, err := os.MkdirTemp(filepath.Dir(dir), key+".tmp-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	manifest, err := h.buildImage(ctx, key, tmp)
	if err != nil {
		return nil, fmt.Errorf("create the image: %w", err)
	}
	manifest.Created, manifest.Seconds = start.UTC(), int(time.Since(start).Seconds())
	// The manifest is written last, so an image with a manifest is complete.
	if err := os.WriteFile(filepath.Join(tmp, "manifest.json"), marshalIndent(manifest), 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return nil, err
	}
	h.logf("Created the image %s in %v.", key, time.Since(start).Round(time.Second))
	return loadImage(dir)
}

// loadImage reads an existing image. The error is fs.ErrNotExist if there is none.
func loadImage(dir string) (*Image, error) {
	if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err != nil {
		return nil, err
	}
	clientKey, err := os.ReadFile(filepath.Join(dir, clientKeyFile))
	if err != nil {
		return nil, err
	}
	hostKey, err := os.ReadFile(filepath.Join(dir, hostKeyFile))
	if err != nil {
		return nil, err
	}
	image := newImage(dir)
	return image, image.parseKeys(clientKey, hostKey)
}

// newImage returns an image that consists of the files in a directory.
func newImage(dir string) *Image { return &Image{dir: dir, disk: filepath.Join(dir, "disk.qcow2")} }

// saveKeys stores the keys in the directory of the image.
func (i *Image) saveKeys(keys *imageKeys) error {
	return errors.Join(
		i.parseKeys(keys.clientPrivate, keys.hostPublic),
		os.WriteFile(filepath.Join(i.dir, clientKeyFile), keys.clientPrivate, 0o600),
		os.WriteFile(filepath.Join(i.dir, hostKeyFile), keys.hostPublic, 0o600),
	)
}

func (i *Image) parseKeys(clientKey, hostKey []byte) (err error) {
	if i.clientKey, err = ssh.ParsePrivateKey(clientKey); err != nil {
		return fmt.Errorf("SSH key of the image: %w", err)
	}
	if i.hostKey, _, _, _, err = ssh.ParseAuthorizedKey(hostKey); err != nil {
		return fmt.Errorf("SSH host key of the image: %w", err)
	}
	return nil
}

// buildImage creates an image in a directory.
func (h *Harness) buildImage(ctx context.Context, key, dir string) (manifest *imageManifest, err error) {
	q, err := h.findQEMU(ctx)
	if err != nil {
		return nil, err
	}
	version, err := q.version(ctx)
	if err != nil {
		return nil, err
	}
	accelerator, err := chooseAccelerator()
	if accelerator == "" {
		return nil, err
	}
	base, err := h.fetch(ctx, baseImage)
	if err != nil {
		return nil, err
	}
	toolPaths, err := h.fetchTools(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := newImageKeys()
	if err != nil {
		return nil, err
	}
	image := newImage(dir)
	if err := image.saveKeys(keys); err != nil {
		return nil, err
	}

	// The logs of a failed attempt are kept.
	logDir := h.path("logs", "image-"+key)
	if err := errors.Join(os.RemoveAll(logDir), os.MkdirAll(logDir, 0o700)); err != nil {
		return nil, err
	}
	slot, err := h.acquireSlot(ctx, "image", newReservation(accelerator, provisionCPUs, provisionMemory))
	if err != nil {
		return nil, err
	}
	defer slot.release()
	seed, err := startSeedServer(key, func(url string) (*cloudConfig, error) { return newProvisioning(keys, url) }, toolPaths)
	if err != nil {
		return nil, err
	}
	defer seed.stop()
	disk := filepath.Join(slot.dir, "disk.qcow2")
	if err := q.runImg(ctx, "create", "-q", "-f", "qcow2", "-b", base, "-F", "qcow2", disk, diskSize); err != nil {
		return nil, err
	}

	m, err := h.startMachine(ctx, image, slot, machineOptions{
		name:     "image",
		disk:     disk,
		cpus:     provisionCPUs,
		memory:   provisionMemory,
		internet: true,
		logDir:   logDir,
		timeout:  provisionTimeout,
		serial:   "ds=nocloud;s=" + seed.url,
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		if stopErr := m.stop(); err == nil {
			err = stopErr
		}
	}()
	if err := m.provision(ctx, dir); err != nil {
		return nil, fmt.Errorf("%w\nThe logs are in %s", err, logDir)
	}

	m.logf("Saving the image")
	// Without the base image, the result is a single file, which is easier to cache and faster to read.
	if err := q.runImg(ctx, "convert", "-O", "qcow2", disk, image.disk); err != nil {
		return nil, err
	}
	return &imageManifest{Key: key, QEMU: version, Accel: string(accelerator), BaseImage: baseImage.URL}, nil
}

// provision waits until cloud-init has installed everything, checks the result and shuts the guest down.
func (m *machine) provision(ctx context.Context, dir string) error {
	console, stopConsole := context.WithCancel(ctx)
	defer stopConsole()
	go m.reportProgress(console)

	ctx, cancel := context.WithTimeout(ctx, provisionTimeout)
	defer cancel()
	if _, err := m.waitForGuest(ctx, ""); err != nil {
		return err
	}
	// The status is also an error if cloud-init reports only warnings, so the file that provision.sh creates decides.
	_, statusErr := m.output(ctx, "cloud-init status --wait --long")
	log, logErr := m.output(ctx, "cat /var/log/cloud-init-output.log")
	if logErr == nil {
		logErr = os.WriteFile(filepath.Join(m.options.logDir, "cloud-init-output.log"), []byte(log), 0o600)
	}
	if _, err := m.output(ctx, "test -e "+guestDir+"/provisioned"); err != nil {
		return errors.Join(fmt.Errorf("the provisioning has failed:\n%s", lastLines(log, 20)), err, statusErr, logErr)
	}
	packages, err := m.output(ctx, "cat "+guestDir+"/packages.lock")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "packages.txt"), []byte(packages+"\n"), 0o600); err != nil {
		return err
	}

	stopConsole()
	m.logf("Shutting down")
	// The connection can end before the command returns.
	if _, err := m.output(ctx, "systemctl poweroff"); err != nil && !errors.Is(err, errConnectionLost) {
		return err
	}
	select {
	case <-m.stopped:
		return m.exit
	case <-time.After(3 * time.Minute):
		return errors.New("the virtual machine does not shut down")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// reportProgress reports the steps of provision.sh, which appear on the console.
func (m *machine) reportProgress(ctx context.Context) {
	path := filepath.Join(m.options.logDir, "console.log")
	reported := 0
	for {
		data, _ := os.ReadFile(path)
		steps := bytes.Split(data, []byte("provision: "))[1:]
		// The last line can still be incomplete.
		for ; reported < len(steps) && bytes.ContainsAny(steps[reported], "\r\n"); reported++ {
			step, _, _ := bytes.Cut(steps[reported], []byte("\n"))
			m.logf("Provisioning: %s", bytes.TrimSpace(step))
		}
		select {
		case <-ctx.Done():
			return
		case <-m.stopped:
			return
		case <-time.After(time.Second):
		}
	}
}

// imageKeys are the SSH keys of an image. They are created together with it, because the image must not be used for
// anything but local tests.
type imageKeys struct {
	clientPrivate, clientPublic []byte
	hostPrivate, hostPublic     []byte
}

func newImageKeys() (*imageKeys, error) {
	var keys imageKeys
	var clientErr, hostErr error
	keys.clientPrivate, keys.clientPublic, clientErr = newSSHKey("pallium test harness")
	keys.hostPrivate, keys.hostPublic, hostErr = newSSHKey("pallium test virtual machine")
	return &keys, errors.Join(clientErr, hostErr)
}

// newSSHKey returns a key pair in the file formats of OpenSSH.
func newSSHKey(comment string) (private, public []byte, err error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(privateKey, comment)
	if err != nil {
		return nil, nil, err
	}
	sshKey, err := ssh.NewPublicKey(publicKey)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(block), bytes.TrimSpace(ssh.MarshalAuthorizedKey(sshKey)), nil
}

// newReservation returns the resources that a machine needs.
func newReservation(a accelerator, cpus, memory int) reservation {
	r := reservation{CPUs: cpus, Memory: int64(memory)*mib + qemuOverhead}
	if a == tcg {
		r.Memory += translationBuffer
	}
	return r
}

// lastLines returns the last n lines of a text.
func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}
