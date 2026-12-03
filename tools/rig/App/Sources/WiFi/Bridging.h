#ifndef Bridging_h
#define Bridging_h

// SSH to a Sony camera and two forwarded channels to its PTP/IP port, from RemoteCam
// (RemingtonWilcox/RemoteCam, MIT). Channel 0 carries commands, channel 1 events.
// Call everything from one thread.
// Sony cameras on every network the phone is on (home Wi-Fi or its own hotspot), as
// comma-separated addresses in `out`. Returns how many. Takes about a second.
int cam_discover(char *out, int cap);
// Whether `host` takes connections on the SSH port Rig logs in through.
int cam_ssh_open(const char *host, int timeout_ms);

#define CAM_UNREACHABLE (-1)
#define CAM_BAD_LOGIN (-3)
#define CAM_FAILED (-4)

// Opening is two steps: `found` gets the camera's SSH key fingerprint, which says which saved login to send.
int cam_ssh_hello(const char *host, char *found, int found_cap);
int cam_ssh_login(const char *user, const char *password);
int cam_ssh_read(int channel, void *buffer, int size, int timeout_ms);
int cam_ssh_read_some(int channel, void *buffer, int size);
int cam_ssh_write(int channel, const void *buffer, int size);
void cam_ssh_close(void);

#endif
