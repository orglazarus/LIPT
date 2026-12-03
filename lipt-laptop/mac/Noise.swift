// SPDX-License-Identifier: MPL-2.0
import AppKit
import SwiftUI
import MetalKit

struct Noise: NSViewRepresentable {
    var paper: Bool
    var connected: Bool
    var staticOnly: Bool
    func makeNSView(context: Context) -> NoiseView { NoiseView(frame:.zero,device:MTLCreateSystemDefaultDevice()) }
    func updateNSView(_ v:NoiseView,context:Context) {
        guard v.paper != paper || v.connected != connected || v.freeze != staticOnly else { return }
        v.paper=paper;v.connected=connected;v.freeze=staticOnly;v.refresh()
    }
}
final class NoiseView: MTKView, MTKViewDelegate {
    var paper=false,connected=false,freeze=false
    private var pipe:MTLRenderPipelineState?, queue:MTLCommandQueue?, tokens:[NSObjectProtocol]=[]
    override init(frame:CGRect,device:MTLDevice?) {
        super.init(frame:frame,device:device)
        guard let device else {return}
        do {
            let src="""
            #include <metal_stdlib>
            using namespace metal;
            vertex float4 vert(uint id [[vertex_id]]) {
                const float2 p[3]={float2(-1,-1),float2(3,-1),float2(-1,3)};return float4(p[id],0,1);
            }
            float hash(float2 p) { return fract(sin(dot(p,float2(127.1,311.7)))*43758.5453); }
            fragment float4 shade(float4 v [[position]],constant float4 &u [[buffer(0)]]) {
                float2 pt=v.xy/u.w;float2 cell=floor(pt/12.0);float h=hash(cell+floor(u.x/8.0));
                float2 q=fract(pt/12.0);float mark=0.0;
                if(h>1.0-u.z){float dots=step(abs(q.x-.5),.055)*step(abs(q.y-.53),.065);
                    mark=dots+step(.65,h)*step(abs(q.x-.5),.055)*step(abs(q.y-.33),.055);}
                float g=(hash(floor(pt)+floor(u.x))-.5)*.035;
                float3 bg=mix(float3(.0471,.0471,.051),float3(.949,.941,.925),u.y);
                return float4(bg+(1.0-2.0*u.y)*(g+min(mark,1.0)*.16),1);
            }
            """
            let lib=try device.makeLibrary(source:src,options:nil)
            let d=MTLRenderPipelineDescriptor()
            d.vertexFunction=lib.makeFunction(name:"vert");d.fragmentFunction=lib.makeFunction(name:"shade")
            d.colorAttachments[0].pixelFormat=colorPixelFormat
            pipe=try device.makeRenderPipelineState(descriptor:d);queue=device.makeCommandQueue()
        } catch { NSLog("LIPT Metal: %@",error.localizedDescription) }
        delegate=self;preferredFramesPerSecond=12;isPaused=true
        for name in [NSApplication.didBecomeActiveNotification,NSApplication.didResignActiveNotification,
                     NSWindow.didChangeOcclusionStateNotification,Notification.Name.NSProcessInfoPowerStateDidChange] {
            tokens.append(NotificationCenter.default.addObserver(forName:name,object:nil,queue:.main){[weak self] _ in self?.refresh()})
        }
        setAccessibilityElement(false)
    }
    required init(coder:NSCoder){fatalError("programmatic only")}
    deinit{for t in tokens{NotificationCenter.default.removeObserver(t)}}
    override func viewDidMoveToWindow(){super.viewDidMoveToWindow();refresh()}
    func refresh(){
        let visible=window?.occlusionState.contains(.visible)==true && NSApp.isActive
        isPaused = !visible || freeze || ProcessInfo.processInfo.isLowPowerModeEnabled
        if isPaused && visible {draw()}
    }
    func mtkView(_ view:MTKView,drawableSizeWillChange size:CGSize){}
    func draw(in view:MTKView){
        guard let pipe,let queue,let pass=currentRenderPassDescriptor,let drawable=currentDrawable,
              let cmd=queue.makeCommandBuffer(),let enc=cmd.makeRenderCommandEncoder(descriptor:pass) else{return}
        var u=SIMD4<Float>(Float(Int(ProcessInfo.processInfo.systemUptime*12)%100000),
            paper ? 1:0,connected ? 0.11:0.08,Float(window?.backingScaleFactor ?? 2))
        enc.setRenderPipelineState(pipe);enc.setFragmentBytes(&u,length:MemoryLayout.size(ofValue:u),index:0)
        enc.drawPrimitives(type:.triangle,vertexStart:0,vertexCount:3);enc.endEncoding()
        cmd.present(drawable);cmd.commit()
    }
}
