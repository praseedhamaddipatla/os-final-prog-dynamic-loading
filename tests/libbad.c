/* libbad.so: refers to symbols nobody defines */
extern void missing_function(void);                       // strong: must be an error
__attribute__((weak)) extern int maybe_missing;           // weak: must become 0 (NULL)

int weak_is_null(void) { return &maybe_missing == 0; }
void call_missing(void) { missing_function(); }
