#include <stdio.h>
#include <string.h>
#include <bpf/libbpf.h>
static char buf[1 << 24];
int main(int c, char **v) {
    for (int i = 1; i < c; i++) {
        struct bpf_object *o = bpf_object__open_file(v[i], NULL);
        struct bpf_program *p;
        bpf_object__for_each_program(p, o) {
            bpf_program__set_type(p, BPF_PROG_TYPE_XDP);
            bpf_program__set_log_level(p, 4);
            bpf_program__set_log_buf(p, buf, sizeof(buf));
        }
        buf[0] = 0;
        int r = bpf_object__load(o);
        char *s = strstr(buf, "processed");
        printf("%s: %s; %.*s\n", v[i], r ? "refused" : "loaded", s ? (int)strcspn(s, "\n") : 0, s ? s : "");
        bpf_object__close(o);
    }
    return 0;
}
