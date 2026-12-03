"""Generate a dependency-free Xcode project for the app and its local privileged helper."""
from pathlib import Path
import hashlib
import json

ROOT = Path(__file__).resolve().parent.parent
objects = {}


def uid(key):
    return hashlib.sha256(key.encode()).hexdigest()[:24].upper()


def add(key, isa, **values):
    identifier = uid(key)
    objects[identifier] = {"isa": isa, **values}
    return identifier


class Ref(str):
    pass


def ref(value):
    return Ref(value)


def encode(value, level=0):
    if isinstance(value, Ref):
        return str(value)
    if isinstance(value, dict):
        return "{\n" + "".join("\t" * (level + 1) + json.dumps(k) + " = " + encode(v, level + 1) + ";\n"
                                 for k, v in value.items()) + "\t" * level + "}"
    if isinstance(value, list):
        return "(" + ", ".join(encode(v, level + 1) for v in value) + ")"
    return json.dumps(value)


sources = sorted(ROOT.glob("Sources/**/*.swift")) + [ROOT / "Sources/Support/ProcessIdentity.c"]
file_refs = {}
for path in sources:
    relative = str(path.relative_to(ROOT))
    file_refs[relative] = add("file:" + relative, "PBXFileReference", lastKnownFileType="sourcecode.c.c" if path.suffix == ".c" else "sourcecode.swift",
                               path=relative, sourceTree="<group>")

app_product = add("appProduct", "PBXFileReference", explicitFileType="wrapper.application", path="Claude Guard.app", sourceTree="BUILT_PRODUCTS_DIR")
helper_product = add("helperProduct", "PBXFileReference", explicitFileType="compiled.mach-o.executable",
                     path="ClaudeGuardHelper", sourceTree="BUILT_PRODUCTS_DIR")
icon_ref = add("icon", "PBXFileReference", lastKnownFileType="image.icns", path="Resources/AppIcon.icns", sourceTree="<group>")
products = add("products", "PBXGroup", children=[ref(app_product), ref(helper_product)], name="Products", sourceTree="<group>")
main_group = add("mainGroup", "PBXGroup", children=[*[ref(v) for v in file_refs.values()], ref(icon_ref), ref(products)], sourceTree="<group>")

project_configs = []
target_configs = {"App": [], "Helper": []}
for mode in ("Debug", "Release"):
    project_configs.append(ref(add("project:" + mode, "XCBuildConfiguration", name=mode, buildSettings={
        "SDKROOT": "macosx", "MACOSX_DEPLOYMENT_TARGET": "13.0", "SWIFT_VERSION": "5.0",
        "CLANG_ENABLE_MODULES": "YES", "SWIFT_OPTIMIZATION_LEVEL": "-Onone" if mode == "Debug" else "-O",
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS": "DEBUG" if mode == "Debug" else "",
        "ENABLE_HARDENED_RUNTIME": "YES", "CODE_SIGN_STYLE": "Manual"
    })))
    for target in target_configs:
        app = target == "App"
        target_configs[target].append(ref(add(target + ":" + mode, "XCBuildConfiguration", name=mode, buildSettings={
            "PRODUCT_BUNDLE_IDENTIFIER": "com.melevate.ClaudeGuard" + ("" if app else ".Helper"),
            "PRODUCT_NAME": "Claude Guard" if app else "ClaudeGuardHelper",
            "PRODUCT_MODULE_NAME": "ClaudeGuard" if app else "ClaudeGuardHelper",
            "INFOPLIST_FILE": "Config/" + target + "-Info.plist",
            "OTHER_CODE_SIGN_FLAGS": "--timestamp=none",
            "CREATE_INFOPLIST_SECTION_IN_BINARY": "NO" if app else "YES",
            "CODE_SIGN_IDENTITY": "Apple Development",
            "SWIFT_OBJC_BRIDGING_HEADER": "Sources/Support/Bridging.h",
            "LD_RUNPATH_SEARCH_PATHS": "$(inherited) @executable_path/../Frameworks",
            "SKIP_INSTALL": "NO" if app else "YES",
            "GENERATE_INFOPLIST_FILE": "NO", "COMBINE_HIDPI_IMAGES": "YES",
            "CURRENT_PROJECT_VERSION": "1", "MARKETING_VERSION": "0.1.0"
        })))

target_ids = {}
for target in ("Helper", "App"):
    entries = []
    for path, reference in file_refs.items():
        include = "/Core/" in path or "/IPC/" in path or path.endswith("ProcessIdentity.c")
        include |= ("/App/" in path and not path.endswith("HappMonitor.swift") if target == "App" else ("/Helper/" in path or path.endswith("HappMonitor.swift")))
        if include:
            entries.append(ref(add(target + ":build:" + path, "PBXBuildFile", fileRef=ref(reference))))
    source_phase = add(target + ":sources", "PBXSourcesBuildPhase", buildActionMask=2147483647, files=entries, runOnlyForDeploymentPostprocessing=0)
    frameworks = add(target + ":frameworks", "PBXFrameworksBuildPhase", buildActionMask=2147483647, files=[], runOnlyForDeploymentPostprocessing=0)
    phases = [ref(source_phase), ref(frameworks)]
    dependencies = []
    if target == "App":
        icon_build = add("iconBuild", "PBXBuildFile", fileRef=ref(icon_ref))
        resources = add("resources", "PBXResourcesBuildPhase", buildActionMask=2147483647, files=[ref(icon_build)], runOnlyForDeploymentPostprocessing=0)
        phases.append(ref(resources))
        embed_file = add("embedFile", "PBXBuildFile", fileRef=ref(helper_product), settings={"ATTRIBUTES": ["CodeSignOnCopy", "RemoveHeadersOnCopy"]})
        embed = add("embed", "PBXCopyFilesBuildPhase", buildActionMask=2147483647, dstPath="$(CONTENTS_FOLDER_PATH)/Library/LaunchServices",
                    dstSubfolderSpec=16, files=[ref(embed_file)], name="Embed Local Helper", runOnlyForDeploymentPostprocessing=0)
        phases.append(ref(embed))
        proxy = add("dependencyProxy", "PBXContainerItemProxy", containerPortal=ref(uid("project")), proxyType=1,
                    remoteGlobalIDString=ref(target_ids["Helper"]), remoteInfo="ClaudeGuardHelper")
        dependencies.append(ref(add("dependency", "PBXTargetDependency", target=ref(target_ids["Helper"]), targetProxy=ref(proxy))))
    configuration = add(target + ":configList", "XCConfigurationList", buildConfigurations=target_configs[target], defaultConfigurationIsVisible=0,
                        defaultConfigurationName="Release")
    target_ids[target] = add(target + ":target", "PBXNativeTarget", buildConfigurationList=ref(configuration), buildPhases=phases, buildRules=[],
                             dependencies=dependencies, name="ClaudeGuard" if target == "App" else "ClaudeGuardHelper",
                             productName="Claude Guard" if target == "App" else "com.melevate.ClaudeGuard.Filter",
                             productReference=ref(app_product if target == "App" else helper_product),
                             productType="com.apple.product-type.application" if target == "App" else "com.apple.product-type.tool")

project_config = add("projectConfigList", "XCConfigurationList", buildConfigurations=project_configs, defaultConfigurationIsVisible=0, defaultConfigurationName="Release")
project = add("project", "PBXProject", attributes={"LastUpgradeCheck": "2700", "BuildIndependentTargetsInParallel": "YES",
              "TargetAttributes": {key: {"ProvisioningStyle": "Manual"} for key in target_ids.values()}},
              buildConfigurationList=ref(project_config), compatibilityVersion="Xcode 14.0", developmentRegion="en",
              knownRegions=["en", "Base"], mainGroup=ref(main_group), productRefGroup=ref(products), projectDirPath="", projectRoot="",
              targets=[ref(target_ids["App"]), ref(target_ids["Helper"])])
output = ROOT / "ClaudeGuard.xcodeproj"
output.mkdir(exist_ok=True)
document = {"archiveVersion": 1, "classes": {}, "objectVersion": 56, "objects": objects, "rootObject": ref(project)}
(output / "project.pbxproj").write_text("// !$*UTF8*$!\n" + encode(document) + "\n")
scheme = output / "xcshareddata/xcschemes"
scheme.mkdir(parents=True, exist_ok=True)
(scheme / "ClaudeGuard.xcscheme").write_text(f'''<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion="2700" version="1.3">
 <BuildAction parallelizeBuildables="YES" buildImplicitDependencies="YES"><BuildActionEntries>
  <BuildActionEntry buildForTesting="YES" buildForRunning="YES" buildForProfiling="YES" buildForArchiving="YES" buildForAnalyzing="YES">
   <BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="{target_ids['App']}" BuildableName="Claude Guard.app" BlueprintName="ClaudeGuard" ReferencedContainer="container:ClaudeGuard.xcodeproj"/>
  </BuildActionEntry>
 </BuildActionEntries></BuildAction>
 <LaunchAction buildConfiguration="Debug" selectedDebuggerIdentifier="Xcode.DebuggerFoundation.Debugger.LLDB" selectedLauncherIdentifier="Xcode.IDEFoundation.Launcher.LLDB" launchStyle="0" useCustomWorkingDirectory="NO" ignoresPersistentStateOnLaunch="NO" debugDocumentVersioning="YES" debugServiceExtension="internal" allowLocationSimulation="NO">
  <BuildableProductRunnable runnableDebuggingMode="0"><BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="{target_ids['App']}" BuildableName="Claude Guard.app" BlueprintName="ClaudeGuard" ReferencedContainer="container:ClaudeGuard.xcodeproj"/></BuildableProductRunnable>
 </LaunchAction>
 <ArchiveAction buildConfiguration="Release" revealArchiveInOrganizer="YES"/>
</Scheme>
''')
print(output)
