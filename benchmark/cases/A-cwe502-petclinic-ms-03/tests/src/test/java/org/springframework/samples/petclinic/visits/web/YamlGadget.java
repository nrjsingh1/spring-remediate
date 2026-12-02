package org.springframework.samples.petclinic.visits.web;

/** Test gadget: its constructor runs only if the app instantiates an attacker-chosen class from YAML. */
public class YamlGadget {
    public static volatile boolean triggered;

    public YamlGadget() {
        triggered = true;
    }
}
