// Starts Node.js for mobile on its own thread and sends its output to logcat.
#include <jni.h>
#include <android/log.h>
#include <pthread.h>
#include <unistd.h>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <dlfcn.h>

static int pipeOut[2];
static int pipeErr[2];

static void *forward(void *arg) {
    int fd = *static_cast<int *>(arg);
    int prio = fd == pipeErr[0] ? ANDROID_LOG_ERROR : ANDROID_LOG_INFO;
    char buf[2048];
    ssize_t n;
    while ((n = read(fd, buf, sizeof buf - 1)) > 0) {
        if (buf[n - 1] == '\n') n--;
        buf[n] = 0;
        __android_log_write(prio, "palmwire-node", buf);
    }
    return nullptr;
}

static void redirectOutput() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);
    pipe(pipeOut);
    pipe(pipeErr);
    dup2(pipeOut[1], STDOUT_FILENO);
    dup2(pipeErr[1], STDERR_FILENO);
    pthread_t a, b;
    pthread_create(&a, nullptr, forward, &pipeOut[0]);
    pthread_create(&b, nullptr, forward, &pipeErr[0]);
    pthread_detach(a);
    pthread_detach(b);
}

// Node's native add-ons (the UDP transport and libsodium) look up Node's functions at load
// time. Android loads app libraries privately, so Node must be opened with RTLD_GLOBAL to
// share its functions with them; it is therefore opened here and not linked directly.
typedef int (*NodeStart)(int, char **);

extern "C" JNIEXPORT jstring JNICALL
Java_io_palmwire_app_NodeRunner_loadNode(JNIEnv *env, jclass) {
    if (!dlopen("libnode.so", RTLD_NOW | RTLD_GLOBAL)) return env->NewStringUTF(dlerror());
    return nullptr;
}

extern "C" JNIEXPORT jint JNICALL
Java_io_palmwire_app_NodeRunner_startNode(JNIEnv *env, jclass, jobjectArray arguments) {
    void *lib = dlopen("libnode.so", RTLD_NOW | RTLD_GLOBAL);
    auto start = lib ? reinterpret_cast<NodeStart>(dlsym(lib, "_ZN4node5StartEiPPc")) : nullptr;
    if (!start) return -100;
    jsize count = env->GetArrayLength(arguments);
    // Node expects every argument in one contiguous block of memory.
    std::vector<std::string> parts;
    size_t total = 0;
    for (jsize i = 0; i < count; i++) {
        auto js = static_cast<jstring>(env->GetObjectArrayElement(arguments, i));
        const char *c = env->GetStringUTFChars(js, nullptr);
        parts.emplace_back(c);
        total += parts.back().size() + 1;
        env->ReleaseStringUTFChars(js, c);
    }
    char *block = static_cast<char *>(calloc(total, 1));
    std::vector<char *> argv;
    char *at = block;
    for (auto &p : parts) {
        memcpy(at, p.c_str(), p.size());
        argv.push_back(at);
        at += p.size() + 1;
    }
    redirectOutput();
    return start(static_cast<int>(argv.size()), argv.data());
}
