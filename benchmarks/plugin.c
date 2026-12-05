int benchValue = 42;

//the loader has to resolve this pointer when it loads the library
static int *volatile value = &benchValue;

int benchAnswer(void) {
  return *value;
}
