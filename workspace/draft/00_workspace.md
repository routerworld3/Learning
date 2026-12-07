**Yes—if User A saves something only on a pooled desktop’s local storage, it is normally lost when that session ends.** Logging in again with the same username does not restore that desktop. Files and supported settings can survive when you configure persistent storage separately. [Amazon WorkSpaces](https://docs.aws.amazon.com/workspaces/latest/adminguide/set-up-pools-create.html?utm_source=chatgpt.com)

The main objects fit together like this:

```mermaid
flowchart TD
    A["AWS base bundle"] --> B["Launch reference Windows WorkSpace"]
    B --> C["Install apps, patches and standard settings"]
    C --> D["Capture custom image"]
    D --> F["Custom bundle"]
    E["Choose CPU, RAM and storage"] --> F

    F --> G["Personal: desktop assigned to User A"]
    F --> H["Pool: group of temporary desktops"]

    G --> I["User A returns to their persistent desktop"]
    H --> J["User A gets a fresh desktop for a new session"]
```

This shows the standard custom-image workflow; Pools supports Windows images. [Amazon WorkSpaces](https://docs.aws.amazon.com/workspaces/latest/adminguide/pools-images-custom-image.html?utm_source=chatgpt.com)

| Object | What it means | Example |
|---|---|---|
| **Image** | Reusable software template: OS, applications and baseline settings | Windows + Chrome + VS Code + security tools |
| **Bundle** | Image combined with compute and storage specifications | Your image + chosen CPU/RAM/disk sizes |
| **WorkSpace** | The actual virtual desktop a user connects to | User A’s Windows desktop |
| **Personal** | A persistent desktop assigned to a specific user | User A returns to their own configured desktop |
| **Pool** | A group of desktops allocated to users for sessions | User A receives an available desktop |
| **Session** | The user’s active period on a desktop | User A’s morning login until the session ends |

One image can support several bundles with different hardware sizes. **The image is a starting template, not a backup of each user’s ongoing work.** [Amazon WorkSpaces](https://docs.aws.amazon.com/workspaces/latest/adminguide/pools-images-custom-image.html?utm_source=chatgpt.com)

For **Personal versus Pools**, the practical difference is:

| Behavior | WorkSpaces Personal | WorkSpaces Pools |
|---|---|---|
| Desktop assignment | Assigned to a specific user | Allocated for a session |
| After logout and a later new login | Saved desktop changes remain | Fresh desktop based on the configured image |
| Applications installed by the user, if permitted | Normally remain | Do not assume they survive; put standard applications in the image |
| User files and preferences | Normally persist on the assigned desktop | Need configured persistence to survive session termination |

These describe normal session behavior; administrative rebuilds or deletion are separate operations. [Persistent Desktop Virtualization](https://aws.amazon.com/workspaces-family/workspaces/faqs/?utm_source=chatgpt.com)

For your **User A example**, suppose you save files, change a bookmark, end the pooled session, and log in tomorrow:

| What User A saved | Available tomorrow? |
|---|---|
| `Desktop\notes.txt`, stored only locally | **No**, unless separately redirected or synchronized |
| A file in local Documents or Downloads | **No**, unless separately redirected or synchronized |
| A file in the enabled **Home Folder** | **Yes**, once synchronized to its S3-backed storage |
| A file saved successfully to an **FSx/network share** | **Yes**, with access to that share |
| Browser bookmarks or supported application preferences | **Yes, if Application Settings Persistence is enabled** |

AWS provides two distinct features: **Home Folders for files** and **Application Settings Persistence for supported preferences**. Enabling settings persistence alone does **not** preserve Desktop, Documents or Downloads; AWS explicitly excludes those folders. [Amazon WorkSpaces](https://docs.aws.amazon.com/workspaces/latest/adminguide/persistent-storage.html?utm_source=chatgpt.com)

**Disconnecting is different from ending the session.** If your connection drops and you reconnect before the configured disconnect timeout, Pools reconnects you to the existing session. Choosing **End Session/Logout**, or exceeding the timeout, results in a new desktop next time. [Amazon WorkSpaces](https://docs.aws.amazon.com/workspaces/latest/adminguide/set-up-pools-create.html?utm_source=chatgpt.com)

**Current AWS service change:** As of December 7, 2026, Pools is closed to new customers—it stopped accepting them July 31, 2026—and support ends December 31, 2027. AWS recommends **Amazon WorkSpaces Applications** for nonpersistent desktops going forward. The explanation above remains relevant to existing Pools environments. [Amazon WorkSpaces](https://docs.aws.amazon.com/workspaces/latest/adminguide/wsp-pools-end-of-support.html?utm_source=chatgpt.com)
