typedef unsigned short u16;
typedef unsigned int u32;
typedef struct Header { u16 kind; u16 size; } Header;
typedef struct Item { u32 value; const char *label; } Item;
typedef union Choice { u32 word; unsigned char bytes[8]; } Choice;
typedef struct Envelope { Header header; Item items[2]; Choice choice; } Envelope;
Envelope envelope={{1,sizeof(Envelope)},{{7,"first"},{9,"second"}},{11}};
volatile u32 output;
void entry(void) { output=envelope.header.kind+envelope.items[1].value+envelope.choice.word; }
