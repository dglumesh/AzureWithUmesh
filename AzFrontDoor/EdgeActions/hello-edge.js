// Azure Front Door edge action: hello-edge
// Adds two response headers so you can see the edge action ran:
//   x-edge-hello: hello from version 1
//   x-edge-now:   Front Door's clock
// For a canary test, create a second version with "version 1" changed to "version 2",
// then add an execution filter that runs it only for requests with the header test: execution.
function handler(event) {
    const now = (event.context && event.context["now"]) || "unknown";
    event.response.headers["x-edge-hello"] = "hello from version 1";
    event.response.headers["x-edge-now"] = String(now);
    event.response.response_code = 200; // 200 = carry on with these changes
    console.log("HELLO v1 " + event.request.uri);
    return event;
}
