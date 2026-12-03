#ifndef Bridging_h
#define Bridging_h

// SSH to a Sony camera and two forwarded channels to its PTP/IP port, from RemoteCam
// (RemingtonWilcox/RemoteCam, MIT). Channel 0 carries commands, channel 1 events.
// Call everything from one thread.
int cam_reachable(const char *host, int timeout_ms);
int cam_find(const char *prefix, char *out, int cap);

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
