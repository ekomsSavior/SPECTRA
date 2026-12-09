/* Benign crash-inspection layout fixture. Never executed by the browser demo. */
struct Packet { unsigned int length; unsigned int status; const char *payload; };
volatile struct Packet packet = {4, 7, "LAB"};
__declspec(noinline) int inspect_packet(const struct Packet *p) { return p->length + p->status; }
void entry(void) { inspect_packet((const struct Packet *)&packet); }
