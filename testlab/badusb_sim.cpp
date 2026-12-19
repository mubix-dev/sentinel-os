#include <fcntl.h>
#include <linux/uinput.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

static void emit(int fd, int type, int code, int value) {
    input_event ev{};
    ev.type = static_cast<unsigned short>(type);
    ev.code = static_cast<unsigned short>(code);
    ev.value = value;
    if (write(fd, &ev, sizeof ev) < 0) {  }
}

static int key_for(char c) {
    static const int letters[26] = {KEY_A, KEY_B, KEY_C, KEY_D, KEY_E, KEY_F, KEY_G, KEY_H, KEY_I,
                                    KEY_J, KEY_K, KEY_L, KEY_M, KEY_N, KEY_O, KEY_P, KEY_Q, KEY_R,
                                    KEY_S, KEY_T, KEY_U, KEY_V, KEY_W, KEY_X, KEY_Y, KEY_Z};
    if (c >= 'a' && c <= 'z') return letters[c - 'a'];
    return KEY_SPACE;
}

int main(int argc, char** argv) {
    int keys = argc > 1 ? atoi(argv[1]) : 200;
    int gap_ms = argc > 2 ? atoi(argv[2]) : 3;

    int fd = open("/dev/uinput", O_WRONLY | O_NONBLOCK);
    if (fd < 0) { perror("open /dev/uinput (run with sudo)"); return 1; }

    ioctl(fd, UI_SET_EVBIT, EV_KEY);
    ioctl(fd, UI_SET_EVBIT, EV_SYN);
    for (int k = KEY_ESC; k <= KEY_SPACE; k++) ioctl(fd, UI_SET_KEYBIT, k);

    uinput_setup setup{};
    setup.id.bustype = BUS_USB;
    setup.id.vendor = 0x1337;
    setup.id.product = 0x0001;
    strncpy(setup.name, "SentinelTest BadUSB Keyboard", UINPUT_MAX_NAME_SIZE - 1);
    if (ioctl(fd, UI_DEV_SETUP, &setup) < 0 || ioctl(fd, UI_DEV_CREATE) < 0) {
        perror("uinput setup");
        return 1;
    }

    printf("Virtual keyboard plugged in. Typing %d keys %d ms apart in 3 seconds - focus a text editor!\n", keys, gap_ms);
    fflush(stdout);
    sleep(3);

    const char* text = "sentinel badusb test ";
    size_t len = strlen(text);
    for (int i = 0; i < keys; i++) {
        int code = key_for(text[i % len]);
        emit(fd, EV_KEY, code, 1);
        emit(fd, EV_SYN, SYN_REPORT, 0);
        emit(fd, EV_KEY, code, 0);
        emit(fd, EV_SYN, SYN_REPORT, 0);
        usleep(gap_ms * 1000);
    }

    printf("Finished sending %d keystrokes. Unplugging the virtual keyboard.\n", keys);
    sleep(1);
    ioctl(fd, UI_DEV_DESTROY);
    close(fd);
    return 0;
}
